#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

FAIL=0

check_forbidden_import() {
  local pkg_dir="$1"
  local forbidden="$2"
  local reason="$3"
  local hits
  hits="$(go list -f '{{.ImportPath}}: {{join .Imports " "}}' "./${pkg_dir}/..." 2>/dev/null | grep -E " ${forbidden}( |$)" || true)"
  if [[ -n "$hits" ]]; then
    echo "[ARCH_FAIL] ${pkg_dir} imports forbidden package '${forbidden}': ${reason}"
    echo "  ${hits}"
    FAIL=1
  fi
}

# Pure domain packages must stay decoupled from transport and I/O
for pure_pkg in internal/catalog internal/model internal/degrade internal/engine internal/feature internal/ssf; do
  check_forbidden_import "$pure_pkg" "net/http" "pure kernel cannot depend on HTTP transport"
  check_forbidden_import "$pure_pkg" "os/exec" "pure kernel cannot spawn external processes"
  check_forbidden_import "$pure_pkg" "database/sql" "pure kernel cannot perform direct DB I/O"
done

# Deterministic jitter invariant across pods and Java/Go shadow parity
check_forbidden_import "internal/engine" "hash/maphash" "maphash uses random per-process seed and breaks multi-replica jitter determinism"

# External wire contract: DecisionView must not declare forbidden json tags
if grep -nE 'json:"(score|hits|featureSnapshot|ruleName)' internal/model/model.go | grep -v '//' >/dev/null 2>&1; then
  # Only fail if inside DecisionView struct
  if awk '/type DecisionView struct/,/^}/' internal/model/model.go | grep -E 'json:"(score|hits|featureSnapshot|ruleName)' >/dev/null 2>&1; then
    echo "[ARCH_FAIL] DecisionView exposes forbidden internal field in JSON tags"
    FAIL=1
  fi
fi

if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi

echo "[ARCH_OK] all structural invariants verified"
