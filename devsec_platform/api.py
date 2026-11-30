from __future__ import annotations

import json
from dataclasses import asdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from urllib.parse import urlparse

from devsec_platform.guardrails import RBACEngine
from devsec_platform.orchestrator import Orchestrator
from devsec_platform.schemas import RemediationPlan, ScanRequest, ScanTarget, UnifiedRisk, validate_scan_request_data

MAX_REQUEST_BODY_BYTES = 2 * 1024 * 1024  # 2 MiB


class RequestTooLarge(Exception):
    pass


def is_authorized(headers: dict, expected_token: str) -> bool:
    token = (expected_token or "").strip()
    if not token:
        return False
    auth_header = headers.get("Authorization", "")
    api_key = headers.get("X-API-Key", "")
    return auth_header == f"Bearer {token}" or api_key == token


class DevSecAPIHandler(BaseHTTPRequestHandler):
    orchestrator = Orchestrator()

    def _cors_headers(self) -> None:
        # Allows the static frontend (product-page-devseckit, served from a
        # different origin — file://, GitHub Pages, or a local dev server) to
        # call this API directly in Connected Mode. Read-only/opt-in nature of
        # every endpoint (auth required, RBAC-gated writes) makes a permissive
        # origin acceptable here; this adds headers only, no behavior change.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type, X-API-Key")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def do_OPTIONS(self) -> None:  # noqa: N802
        self.send_response(204)
        self._cors_headers()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _json(self, status: int, payload: dict) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self._cors_headers()
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0") or 0)
        if not length:
            return {}
        if length > MAX_REQUEST_BODY_BYTES:
            raise RequestTooLarge(f"request body exceeds {MAX_REQUEST_BODY_BYTES} bytes")
        raw = self.rfile.read(length)
        return json.loads(raw.decode("utf-8"))

    def _allow_local_paths(self) -> bool:
        return os.environ.get("DEVSEC_API_ALLOW_LOCAL_PATHS", "").strip() == "1"

    def _is_authorized(self) -> bool:
        token = os.environ.get("DEVSEC_API_TOKEN", "").strip()
        return is_authorized(dict(self.headers), token)

    def _allowed_roles(self) -> set[str]:
        raw = os.environ.get("DEVSEC_API_ALLOWED_ROLES", "security_engineer,appsec_lead,developer")
        return {r.strip() for r in raw.split(",") if r.strip()}

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self._json(200, {"status": "ok"})
            return

        if parsed.path.startswith("/api/") and not self._is_authorized():
            self._json(401, {"error": "unauthorized"})
            return

        if parsed.path == "/api/v1/plugins":
            self._json(200, {"plugins": self.orchestrator.registry.list_plugins()})
            return

        self._json(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path.startswith("/api/") and not self._is_authorized():
            self._json(401, {"error": "unauthorized"})
            return

        if parsed.path == "/api/v1/scans":
            try:
                payload = self._read_json()
            except RequestTooLarge as exc:
                self._json(413, {"error": str(exc)})
                return
            try:
                validate_scan_request_data(payload)
                allowed_roles = self._allowed_roles()
                req_roles = payload.get("roles", [])
                disallowed = [r for r in req_roles if r not in allowed_roles]
                if disallowed:
                    self._json(403, {"error": f"disallowed roles: {','.join(disallowed)}"})
                    return
                target_data = payload.get("target", {})
                target = ScanTarget(
                    repo_url=target_data.get("repo_url", "local://repo"),
                    branch=target_data.get("branch", "main"),
                    commit_sha=target_data.get("commit_sha"),
                    environment=target_data.get("environment", "dev"),
                    runtime_url=target_data.get("runtime_url"),
                )
                request = ScanRequest(
                    event_type=payload.get("event_type", "pr"),
                    target=target,
                    requested_plugins=payload.get("requested_plugins"),
                    context=payload.get("context", {}),
                    actor=payload.get("actor"),
                    roles=payload.get("roles"),
                )
                response = self.orchestrator.run(request, allow_local_path=self._allow_local_paths())
                self._json(200, asdict(response))
            except PermissionError as exc:
                self._json(403, {"error": str(exc)})
            except Exception as exc:
                self._json(400, {"error": str(exc)})
            return

        if parsed.path == "/api/v1/remediations/preview":
            try:
                payload = self._read_json()
            except RequestTooLarge as exc:
                self._json(413, {"error": str(exc)})
                return
            roles = payload.get("roles", [])
            auth = RBACEngine.authorize(roles, "remediate:propose")
            if not auth.allowed:
                self._json(403, {"error": auth.reason})
                return
            repo = payload.get("repo", "owner/repo")
            plan = payload.get("plan", {})
            result = {
                "created": False,
                "branch": f"codex/remediate-{plan.get('risk_id', 'risk').lower()}",
                "pr_url": f"https://github.com/{repo}/pulls",
                "title": f"fix(security): remediate {plan.get('risk_id', 'RISK')}",
            }
            self._json(200, result)
            return

        if parsed.path == "/api/v1/remediations/apply-and-verify":
            try:
                payload = self._read_json()
            except RequestTooLarge as exc:
                self._json(413, {"error": str(exc)})
                return
            try:
                plan_data = payload.get("plan", {})
                risk_data = payload.get("risk", {})
                plan = RemediationPlan(
                    risk_id=plan_data.get("risk_id", ""),
                    action_type=plan_data.get("action_type", "github_pr"),
                    files_to_change=plan_data.get("files_to_change", []),
                    patch_summary=plan_data.get("patch_summary", ""),
                    validation_steps=plan_data.get("validation_steps", []),
                    safe_to_auto_apply=plan_data.get("safe_to_auto_apply", False),
                    auto_patch_type=plan_data.get("auto_patch_type"),
                )
                risk = UnifiedRisk(
                    risk_id=risk_data.get("risk_id", plan.risk_id),
                    title=risk_data.get("title", ""),
                    severity=risk_data.get("severity", "MEDIUM"),
                    exploitability_score=risk_data.get("exploitability_score", 0.0),
                    exposure_score=risk_data.get("exposure_score", 0.0),
                    business_impact_score=risk_data.get("business_impact_score", 0.0),
                    composite_score=risk_data.get("composite_score", 0.0),
                    business_service=risk_data.get("business_service", "unknown"),
                    internet_exposed=risk_data.get("internet_exposed", False),
                    correlated_findings=risk_data.get("correlated_findings", []),
                    recommendation=risk_data.get("recommendation", ""),
                )
                result = self.orchestrator.apply_and_verify_remediation(
                    plan=plan,
                    risk=risk,
                    repo_root=payload.get("repo_root", "."),
                    roles=payload.get("roles", []),
                    actor=payload.get("actor", "api-user"),
                    apply_in_place=payload.get("apply_in_place", False),
                )
                self._json(200, result)
            except PermissionError as exc:
                self._json(403, {"error": str(exc)})
            except Exception as exc:
                self._json(400, {"error": str(exc)})
            return

        self._json(404, {"error": "not_found"})


def run_api_server(host: str = "127.0.0.1", port: int = 8787) -> None:
    server = ThreadingHTTPServer((host, port), DevSecAPIHandler)
    print(f"DevSec platform API listening on http://{host}:{port}")
    server.serve_forever()


if __name__ == "__main__":
    run_api_server()
