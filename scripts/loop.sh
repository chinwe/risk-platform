#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

MAX_ITERS=3
GOAL="verify-green"
VERIFY_CMD="bash ${ROOT_DIR}/scripts/verify.sh"
FIX_CMD=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --max-iters) MAX_ITERS="$2"; shift 2 ;;
    --goal) GOAL="$2"; shift 2 ;;
    --cmd) VERIFY_CMD="$2"; shift 2 ;;
    --fix) FIX_CMD="$2"; shift 2 ;;
    *) echo "unknown flag: $1" >&2; exit 2 ;;
  esac
done

mkdir -p .verify
LOG_FILE=".verify/loop-log.jsonl"

for iter in $(seq 1 "$MAX_ITERS"); do
  START_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
  set +e
  bash -c "$VERIFY_CMD"
  CODE=$?
  set -e
  END_MS="$(python3 -c 'import time; print(int(time.time()*1000))')"
  DUR_MS=$((END_MS - START_MS))
  SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"

  STATUS="fail"
  if [[ "$CODE" -eq 0 ]]; then
    STATUS="pass"
  fi

  python3 - "$iter" "$GOAL" "$STATUS" "$CODE" "$DUR_MS" "$SHA" "$(date -u +"%Y-%m-%dT%H:%M:%SZ")" >> "$LOG_FILE" <<'PY'
import json, sys
print(json.dumps({
    "iter": int(sys.argv[1]),
    "goal": sys.argv[2],
    "status": sys.argv[3],
    "exit_code": int(sys.argv[4]),
    "duration_ms": int(sys.argv[5]),
    "git_sha": sys.argv[6],
    "ts": sys.argv[7],
}))
PY

  if [[ "$CODE" -eq 0 ]]; then
    echo "[LOOP_OK] goal=${GOAL} converged on iter=${iter}/${MAX_ITERS} (${DUR_MS}ms)"
    exit 0
  fi

  if [[ -n "$FIX_CMD" && "$iter" -lt "$MAX_ITERS" ]]; then
    echo "[LOOP_FIX] iter=${iter} failed; invoking fix command"
    bash -c "$FIX_CMD" || true
  else
    echo "[LOOP_STOP] goal=${GOAL} failed at iter=${iter}/${MAX_ITERS}; inspect .verify/evidence.json" >&2
    exit "$CODE"
  fi
done
