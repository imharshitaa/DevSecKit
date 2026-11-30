#!/usr/bin/env bash
set -euo pipefail

IMAGE_REF=${1:-}
REPORT=${2:-reports/trivy-image.json}
TRIVY_IMAGE=${TRIVY_IMAGE:-aquasec/trivy:0.52.2}
TRIVY_TIMEOUT_SECONDS=${TRIVY_TIMEOUT_SECONDS:-900}

if [[ -z "$IMAGE_REF" ]]; then
  echo "Usage: $0 <image_ref> [report_path]"
  exit 2
fi

mkdir -p "$(dirname "$REPORT")"
REPORT_DIR=$(cd "$(dirname "$REPORT")" && pwd -P)
REPORT_FILE=$(basename "$REPORT")
REPORT_ABS="$REPORT_DIR/$REPORT_FILE"

TIMEOUT_BIN=""
if command -v timeout >/dev/null 2>&1; then
  TIMEOUT_BIN="timeout"
elif command -v gtimeout >/dev/null 2>&1; then
  TIMEOUT_BIN="gtimeout"
fi

echo "[INFO] SCA (Trivy image) target: $IMAGE_REF"
echo "[INFO] Report: $REPORT_ABS"
echo "[INFO] Timeout seconds: $TRIVY_TIMEOUT_SECONDS"

set +e
if command -v trivy >/dev/null 2>&1; then
  echo "[INFO] Running Trivy via local binary"
  if [[ -n "$TIMEOUT_BIN" ]]; then
    "$TIMEOUT_BIN" "$TRIVY_TIMEOUT_SECONDS" trivy image "$IMAGE_REF" --scanners vuln --format json --output "$REPORT_ABS" --exit-code 0
  else
    trivy image "$IMAGE_REF" --scanners vuln --format json --output "$REPORT_ABS" --exit-code 0
  fi
  RC=$?
elif command -v docker >/dev/null 2>&1; then
  echo "[INFO] Running Trivy via Docker image: $TRIVY_IMAGE"
  if [[ -n "$TIMEOUT_BIN" ]]; then
    "$TIMEOUT_BIN" "$TRIVY_TIMEOUT_SECONDS" docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
      image "$IMAGE_REF" --scanners vuln --format json --output "/out/$REPORT_FILE" --exit-code 0
  else
    docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
      image "$IMAGE_REF" --scanners vuln --format json --output "/out/$REPORT_FILE" --exit-code 0
  fi
  RC=$?
else
  echo "[ERROR] trivy or docker is required."
  echo "[HINT] Install Trivy: brew install trivy"
  exit 1
fi
set -e

if [[ ${RC:-1} -eq 124 ]]; then
  echo "[ERROR] Trivy timed out after ${TRIVY_TIMEOUT_SECONDS}s."
  exit 124
fi
if [[ ${RC:-1} -ne 0 ]]; then
  echo "[ERROR] Trivy failed (exit ${RC})."
  exit "$RC"
fi

if [[ ! -s "$REPORT_ABS" ]]; then
  echo "[ERROR] Trivy did not produce a report."
  exit 1
fi

echo "[OK] SCA (Trivy image) scan finished"
