from __future__ import annotations

import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SBOM_SCRIPT = ROOT / "scanners/sbom/trivy-sbom.sh"

SUPPORTED_FORMATS = {"cyclonedx", "spdx-json"}


def generate_sbom(
    target_path: str,
    output_dir: Path,
    formats: list[str] | None = None,
    image_ref: str | None = None,
    timeout_seconds: int = 600,
) -> dict[str, str]:
    """Generate SBOM report(s) via Trivy for a filesystem target and, optionally, a container image.

    Returns {key: report_path} for every requested format/mode combination.
    A failed generation still gets a key, but its value is an "ERROR: ..."
    string rather than a path -- callers must never treat a missing/failed
    entry as a fabricated success.
    """
    formats = formats or ["cyclonedx", "spdx-json"]
    invalid = [f for f in formats if f not in SUPPORTED_FORMATS]
    if invalid:
        raise ValueError(f"unsupported SBOM format(s): {','.join(invalid)}")

    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    if not SBOM_SCRIPT.exists():
        raise RuntimeError(f"SBOM scanner script missing: {SBOM_SCRIPT}")

    jobs = [("fs", target_path, fmt, fmt) for fmt in formats]
    if image_ref:
        jobs.extend([("image", image_ref, fmt, f"{fmt}-image") for fmt in formats])

    results: dict[str, str] = {}
    for mode, target, fmt, key in jobs:
        report_path = output_dir / f"sbom-{key}.json"
        cmd = [str(SBOM_SCRIPT), target, str(report_path), fmt, mode]
        try:
            proc = subprocess.run(cmd, text=True, capture_output=True, timeout=timeout_seconds)
            if proc.returncode != 0 or not report_path.exists():
                reason = (proc.stderr or proc.stdout or f"trivy sbom failed with exit {proc.returncode}").strip()
                results[key] = f"ERROR: {reason}"
                continue
            results[key] = str(report_path)
        except subprocess.TimeoutExpired:
            results[key] = f"ERROR: trivy sbom timed out after {timeout_seconds}s"

    return results
