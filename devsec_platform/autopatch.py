from __future__ import annotations

import difflib
import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from devsec_platform.schemas import RemediationPlan, UnifiedRisk


@dataclass
class PatchResult:
    applied: bool
    file_diffs: dict[str, str] = field(default_factory=dict)
    reason: str = ""


# Checkov check_id -> (attribute, unsafe_value, safe_value). Deliberately
# small (<=5 entries): a patch only applies when the exact unsafe value is
# found on the finding's own reported line -- anything else falls back to a
# plan-only recommendation rather than a blind rewrite.
IAC_BOOLEAN_FLIPS: dict[str, tuple[str, str, str]] = {
    "CKV_AWS_16": ("storage_encrypted", "false", "true"),
    "CKV_AWS_17": ("publicly_accessible", "true", "false"),
    "CKV_AWS_21": ("enabled", "false", "true"),
    "CKV_AWS_163": ("scan_on_push", "false", "true"),
    "CKV_GCP_29": ("uniform_bucket_level_access", "false", "true"),
}


def _unified_diff(path: str, before: str, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            before.splitlines(keepends=True),
            after.splitlines(keepends=True),
            fromfile=f"a/{path}",
            tofile=f"b/{path}",
        )
    )


def _resolve_in_root(repo_root: Path, file_path: str) -> Path | None:
    root = repo_root.resolve()
    candidate = (root / file_path).resolve()
    if candidate != root and root not in candidate.parents:
        return None
    return candidate


def _sca_dependency_bump(finding: dict[str, Any], repo_root: Path) -> PatchResult:
    tags = finding.get("tags") or {}
    package = tags.get("package")
    fixed_version = tags.get("fixed_version")
    file_path = finding.get("file_path", "")

    if not package or not fixed_version or fixed_version in ("N/A", ""):
        return PatchResult(False, reason="missing package/fixed_version metadata for SCA bump")

    target = _resolve_in_root(repo_root, file_path)
    if target is None:
        return PatchResult(False, reason=f"path escapes repository root: {file_path}")
    if not target.exists():
        return PatchResult(False, reason=f"file not found: {file_path}")

    name = Path(file_path).name
    before = target.read_text(encoding="utf-8")

    if name == "requirements.txt":
        pattern = re.compile(
            rf"^({re.escape(package)})\s*(?:==|>=|<=|~=|>|<)?\s*[\w\.\-\*]*\s*$",
            re.IGNORECASE | re.MULTILINE,
        )
        match = pattern.search(before)
        if not match:
            return PatchResult(False, reason=f"{package} not found in {file_path}")
        after = pattern.sub(f"{match.group(1)}=={fixed_version}", before, count=1)
    elif name == "package.json":
        try:
            data = json.loads(before)
        except Exception as exc:
            return PatchResult(False, reason=f"invalid JSON in {file_path}: {exc}")
        found = False
        for section in ("dependencies", "devDependencies"):
            deps = data.get(section) or {}
            if package in deps:
                current = str(deps[package])
                prefix = current[0] if current and current[0] in "^~" else ""
                deps[package] = f"{prefix}{fixed_version}"
                found = True
        if not found:
            return PatchResult(False, reason=f"{package} not found in {file_path} dependencies")
        after = json.dumps(data, indent=2) + "\n"
    else:
        return PatchResult(
            False,
            reason=f"unsupported SCA manifest type (only requirements.txt/package.json): {file_path}",
        )

    if after == before:
        return PatchResult(False, reason="no change produced (already at fixed version?)")

    target.write_text(after, encoding="utf-8")
    return PatchResult(True, file_diffs={file_path: _unified_diff(file_path, before, after)})


def _iac_boolean_flip(finding: dict[str, Any], repo_root: Path) -> PatchResult:
    rule_id = finding.get("rule_id", "")
    entry = IAC_BOOLEAN_FLIPS.get(rule_id)
    if not entry:
        return PatchResult(False, reason=f"no boolean-flip rule for check_id={rule_id}")
    attribute, unsafe_value, safe_value = entry

    file_path = finding.get("file_path", "")
    line_no = finding.get("line")
    if not file_path or not line_no:
        return PatchResult(False, reason="finding missing file_path/line for IaC flip")

    target = _resolve_in_root(repo_root, file_path)
    if target is None:
        return PatchResult(False, reason=f"path escapes repository root: {file_path}")
    if not target.exists():
        return PatchResult(False, reason=f"file not found: {file_path}")

    before_lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    idx = line_no - 1
    if idx < 0 or idx >= len(before_lines):
        return PatchResult(False, reason=f"line {line_no} out of range in {file_path}")

    line = before_lines[idx]
    pattern = re.compile(rf"(\b{re.escape(attribute)}\b\s*=\s*){re.escape(unsafe_value)}\b", re.IGNORECASE)
    if not pattern.search(line):
        return PatchResult(
            False,
            reason=f"expected '{attribute} = {unsafe_value}' not found on {file_path}:{line_no}",
        )

    after_lines = list(before_lines)
    after_lines[idx] = pattern.sub(rf"\g<1>{safe_value}", line, count=1)

    before = "".join(before_lines)
    after = "".join(after_lines)
    target.write_text(after, encoding="utf-8")
    return PatchResult(True, file_diffs={file_path: _unified_diff(file_path, before, after)})


def _placeholder_for(file_path: str, env_name: str) -> str | None:
    suffix = Path(file_path).suffix.lower()
    if suffix == ".py":
        return f'os.environ["{env_name}"]'
    if suffix in (".js", ".ts", ".tsx", ".jsx"):
        return f"process.env.{env_name}"
    name = Path(file_path).name.lower()
    if name == ".env" or name.startswith(".env."):
        # Never substitute inside a real env file -- that *is* the secret store.
        return None
    return f"${{{env_name}}}"


def _secrets_env_substitution(finding: dict[str, Any], repo_root: Path) -> PatchResult:
    file_path = finding.get("file_path", "")
    line_no = finding.get("line")
    evidence = (finding.get("evidence") or "").strip()
    rule_id = finding.get("rule_id", "secret")

    if not file_path or not line_no or not evidence:
        return PatchResult(False, reason="finding missing file_path/line/evidence for secrets substitution")

    target = _resolve_in_root(repo_root, file_path)
    if target is None:
        return PatchResult(False, reason=f"path escapes repository root: {file_path}")
    if not target.exists():
        return PatchResult(False, reason=f"file not found: {file_path}")

    before_lines = target.read_text(encoding="utf-8").splitlines(keepends=True)
    idx = line_no - 1
    if idx < 0 or idx >= len(before_lines):
        return PatchResult(False, reason=f"line {line_no} out of range in {file_path}")

    line = before_lines[idx]
    if evidence not in line:
        return PatchResult(False, reason=f"expected secret value not found verbatim on {file_path}:{line_no}")

    # Name derived from rule_id + a hash of location -- never from secret
    # content, so the placeholder can't leak anything about the real value.
    short_hash = hashlib.sha1(f"{file_path}:{line_no}:{rule_id}".encode("utf-8")).hexdigest()[:8].upper()
    env_name = f"DEVSEC_SECRET_{short_hash}"

    placeholder = _placeholder_for(file_path, env_name)
    if placeholder is None:
        return PatchResult(False, reason=f"refusing to rewrite an actual env file: {file_path}")

    after_lines = list(before_lines)
    after_lines[idx] = line.replace(evidence, placeholder)

    before = "".join(before_lines)
    after = "".join(after_lines)
    target.write_text(after, encoding="utf-8")

    env_example = repo_root.resolve() / ".env.example"
    env_before = env_example.read_text(encoding="utf-8") if env_example.exists() else ""
    diffs = {file_path: _unified_diff(file_path, before, after)}
    if f"{env_name}=" not in env_before:
        needs_newline = bool(env_before) and not env_before.endswith("\n")
        env_after = env_before + ("\n" if needs_newline else "") + f"{env_name}=\n"
        env_example.write_text(env_after, encoding="utf-8")
        diffs[".env.example"] = _unified_diff(".env.example", env_before, env_after)

    return PatchResult(True, file_diffs=diffs)


_HANDLERS: dict[str, Callable[[dict[str, Any], Path], PatchResult]] = {
    "sca_dependency_bump": _sca_dependency_bump,
    "iac_boolean_flip": _iac_boolean_flip,
    "secrets_env_substitution": _secrets_env_substitution,
}

# Which plugin_type must be re-run to verify a given auto_patch_type.
AUTO_PATCH_PLUGIN_TYPE: dict[str, str] = {
    "sca_dependency_bump": "sca",
    "iac_boolean_flip": "iac",
    "secrets_env_substitution": "secrets",
}


def generate_patch(plan: RemediationPlan, risk: UnifiedRisk, repo_root: str) -> PatchResult:
    if plan.auto_patch_type is None:
        return PatchResult(False, reason="plan has no auto_patch_type; remains plan-only")

    handler = _HANDLERS.get(plan.auto_patch_type)
    if handler is None:
        return PatchResult(False, reason=f"unsupported auto_patch_type: {plan.auto_patch_type}")

    root = Path(repo_root)
    allowed = set(plan.files_to_change)
    candidates = [f for f in risk.correlated_findings if f.get("file_path") in allowed]
    if not candidates:
        return PatchResult(False, reason="no correlated finding matches plan.files_to_change")

    last_reason = "no applicable finding found"
    for finding in candidates:
        result = handler(finding, root)
        if result.applied:
            return result
        last_reason = result.reason
    return PatchResult(False, reason=last_reason)
