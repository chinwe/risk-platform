#!/usr/bin/env bash
set -euo pipefail

SKILL_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ROOT_DIR="$(cd "${SKILL_DIR}/../../.." && pwd)"
cd "$ROOT_DIR"

SYNC_COMMIT="2d37b27ec366040cfb2773b7b5daef335bd0e30b"
TLC_VERSION="1.7.4"
TLC_SHA256="936a262061c914694dfd669a543be24573c45d5aa0ff20a8b96b23d01e050e88"
TLC_URL="https://github.com/tlaplus/tlaplus/releases/download/v${TLC_VERSION}/tla2tools.jar"
TLC_JAR="${TLA2TOOLS:-${HOME}/.cache/tla2tools/${TLC_VERSION}/tla2tools.jar}"

OUT_DIR="${ROOT_DIR}/.verify/formal-engine"
mkdir -p "$OUT_DIR"

TMP_BIN="${OUT_DIR}/verify-engine-props.$$"
cleanup() {
  rm -f "$TMP_BIN"
  rm -rf "${OUT_DIR}/states"
}
trap cleanup EXIT

echo "==> [1/3] Coverage drift check (sync commit ${SYNC_COMMIT:0:7})"
COVERED_FILES=(
  "internal/engine/compiler.go"
  "internal/engine/engine.go"
  "internal/engine/router.go"
  "internal/engine/spec.go"
  "internal/engine/jitter.go"
)
if git rev-parse --verify "${SYNC_COMMIT}^{commit}" >/dev/null 2>&1; then
  DRIFT_COMMITS="$(git log --oneline "${SYNC_COMMIT}..HEAD" -- "${COVERED_FILES[@]}" || true)"
  DRIFT_WT="$(git status --short -- "${COVERED_FILES[@]}" || true)"
  if [[ -n "$DRIFT_COMMITS" || -n "$DRIFT_WT" ]]; then
    echo "[DRIFT_WARN] covered engine files changed since sync commit ${SYNC_COMMIT:0:7}:"
    [[ -n "$DRIFT_COMMITS" ]] && echo "$DRIFT_COMMITS"
    [[ -n "$DRIFT_WT" ]] && echo "$DRIFT_WT"
    echo "Review EngineCore.tla against the diff before trusting model results."
  else
    echo "[DRIFT_OK] covered files match sync commit ${SYNC_COMMIT:0:7}"
  fi
fi

echo "==> [2/3] Code-level exhaustive property check (internal/engine)"
go build -o "$TMP_BIN" "${SKILL_DIR}/scripts/verify_engine_props.go"
set +e
"$TMP_BIN"
CODE_RC=$?
set -e

echo "==> [3/3] TLC ${TLC_VERSION} exhaustive model check (EngineCore.tla)"
if [[ ! -f "$TLC_JAR" ]]; then
  mkdir -p "$(dirname "$TLC_JAR")"
  curl -fsSL -o "$TLC_JAR" "$TLC_URL"
fi
echo "${TLC_SHA256}  ${TLC_JAR}" | sha256sum -c - >/dev/null

set +e
java -cp "$TLC_JAR" tlc2.TLC \
  -workers 1 \
  -metadir "${OUT_DIR}/states" \
  -config "${SKILL_DIR}/specs/EngineCore.cfg" \
  "${SKILL_DIR}/specs/EngineCore.tla" \
  > "${OUT_DIR}/tlc.out" 2>&1
TLC_RC=$?
set -e

grep -E "Model checking completed|states generated|Invariant .* is violated|Error:" "${OUT_DIR}/tlc.out" || true
echo "Full TLC log saved to .verify/formal-engine/tlc.out"

if [[ "$CODE_RC" -ne 0 || "$TLC_RC" -ne 0 ]]; then
  echo "[FORMAL_FAIL] code_rc=${CODE_RC} tlc_rc=${TLC_RC}" >&2
  exit 1
fi

echo "[FORMAL_OK] all code-level and TLA+ invariants hold"
