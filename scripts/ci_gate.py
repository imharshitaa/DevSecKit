#!/usr/bin/env python3
"""Stdlib-only CI severity gate. Reads a DevSecKit scan-output.json, prints a
severity table, and exits non-zero only when DEVSEC_CI_ENFORCE=1 and the
configured threshold severity (or worse) is present. Warn-only by default
(DEVSEC_CI_ENFORCE=0) so a first rollout never red-X's CI unexpectedly."""
from __future__ import annotations

import json
import os
import sys

SEVERITY_RANK = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}


def evaluate(scan_output: dict, fail_severity: str = "HIGH") -> dict:
    counts = {sev: 0 for sev in SEVERITY_RANK}
    for risk in scan_output.get("unified_risks", []):
        sev = (risk.get("severity") or "").upper()
        if sev in counts:
            counts[sev] += 1

    threshold = SEVERITY_RANK.get(fail_severity.upper(), SEVERITY_RANK["HIGH"])
    breach_severities = [sev for sev, rank in SEVERITY_RANK.items() if rank >= threshold and counts.get(sev, 0) > 0]
    return {
        "counts": counts,
        "total": sum(counts.values()),
        "fail_severity": fail_severity.upper(),
        "breached": bool(breach_severities),
        "breach_severities": breach_severities,
    }


def render_table(result: dict) -> str:
    lines = ["Severity | Count", "-------- | -----"]
    for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
        lines.append(f"{sev:<8} | {result['counts'].get(sev, 0)}")
    lines.append("")
    lines.append(f"Total risks: {result['total']}")
    lines.append(f"Fail-on severity: {result['fail_severity']} (enforce={os.environ.get('DEVSEC_CI_ENFORCE', '0')})")
    if result["breached"]:
        lines.append(f"THRESHOLD BREACHED: {', '.join(result['breach_severities'])}")
    else:
        lines.append("No risks at or above the fail-on severity.")
    return "\n".join(lines)


def main() -> int:
    if len(sys.argv) < 2:
        print("usage: ci_gate.py <scan-output.json>", file=sys.stderr)
        return 2

    with open(sys.argv[1], encoding="utf-8") as fh:
        scan_output = json.load(fh)

    fail_severity = os.environ.get("DEVSEC_CI_FAIL_SEVERITY", "HIGH")
    enforce = os.environ.get("DEVSEC_CI_ENFORCE", "0").strip() == "1"

    result = evaluate(scan_output, fail_severity)
    print(render_table(result))

    if enforce and result["breached"]:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
