#!/usr/bin/env bash
set -euo pipefail

TARGET=${1:-}
REPORT=${2:-}
FORMAT=${3:-cyclonedx}
MODE=${4:-fs}
TRIVY_IMAGE=${TRIVY_IMAGE:-aquasec/trivy:0.52.2}
TRIVY_TIMEOUT_SECONDS=${TRIVY_TIMEOUT_SECONDS:-900}

if [[ -z "$TARGET" || -z "$REPORT" ]]; then
  echo "Usage: $0 <target_path_or_image_ref> <report_path> [cyclonedx|spdx-json] [fs|image]"
  exit 2
fi

if [[ "$FORMAT" != "cyclonedx" && "$FORMAT" != "spdx-json" ]]; then
  echo "[ERROR] Unsupported SBOM format: $FORMAT (expected cyclonedx or spdx-json)"
  exit 2
fi

if [[ "$MODE" != "fs" && "$MODE" != "image" ]]; then
  echo "[ERROR] Unsupported scan mode: $MODE (expected fs or image)"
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

if [[ "$MODE" == "fs" ]]; then
  if [[ ! -d "$TARGET" ]]; then
    echo "[ERROR] Target directory not found: $TARGET"
    exit 2
  fi
  TARGET_ABS=$(cd "$TARGET" && pwd -P)
else
  TARGET_ABS="$TARGET"
fi

echo "[INFO] SBOM (Trivy $FORMAT, $MODE) target: $TARGET_ABS"
echo "[INFO] Report: $REPORT_ABS"
echo "[INFO] Timeout seconds: $TRIVY_TIMEOUT_SECONDS"

set +e
if command -v trivy >/dev/null 2>&1; then
  echo "[INFO] Running Trivy via local binary"
  if [[ -n "$TIMEOUT_BIN" ]]; then
    "$TIMEOUT_BIN" "$TRIVY_TIMEOUT_SECONDS" trivy "$MODE" "$TARGET_ABS" --format "$FORMAT" --output "$REPORT_ABS" --exit-code 0
  else
    trivy "$MODE" "$TARGET_ABS" --format "$FORMAT" --output "$REPORT_ABS" --exit-code 0
  fi
  RC=$?
elif command -v docker >/dev/null 2>&1; then
  echo "[INFO] Running Trivy via Docker image: $TRIVY_IMAGE"
  if [[ "$MODE" == "fs" ]]; then
    if [[ -n "$TIMEOUT_BIN" ]]; then
      "$TIMEOUT_BIN" "$TRIVY_TIMEOUT_SECONDS" docker run --rm -v "$TARGET_ABS:/src:ro" -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
        fs /src --format "$FORMAT" --output "/out/$REPORT_FILE" --exit-code 0
    else
      docker run --rm -v "$TARGET_ABS:/src:ro" -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
        fs /src --format "$FORMAT" --output "/out/$REPORT_FILE" --exit-code 0
    fi
  else
    if [[ -n "$TIMEOUT_BIN" ]]; then
      "$TIMEOUT_BIN" "$TRIVY_TIMEOUT_SECONDS" docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
        image "$TARGET_ABS" --format "$FORMAT" --output "/out/$REPORT_FILE" --exit-code 0
    else
      docker run --rm -v /var/run/docker.sock:/var/run/docker.sock -v "$REPORT_DIR:/out" "$TRIVY_IMAGE" \
        image "$TARGET_ABS" --format "$FORMAT" --output "/out/$REPORT_FILE" --exit-code 0
    fi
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
  echo "[ERROR] Trivy did not produce an SBOM report."
  exit 1
fi

echo "[OK] SBOM ($FORMAT, $MODE) generation finished"
