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

for pure_pkg in internal/catalog internal/model internal/degrade internal/engine internal/feature internal/ssf internal/dbsc internal/agentgov internal/regfunnel internal/devicefp internal/spaceguard; do
  check_forbidden_import "$pure_pkg" "net/http" "pure kernel cannot depend on HTTP transport"
  check_forbidden_import "$pure_pkg" "os/exec" "pure kernel cannot spawn external processes"
  check_forbidden_import "$pure_pkg" "database/sql" "pure kernel cannot perform direct DB I/O"
done

check_forbidden_import "internal/engine" "hash/maphash" "maphash uses random per-process seed and breaks multi-replica jitter determinism"
check_forbidden_import "internal/adapter" "github.com/chinwe/risk-platform/internal/server" "adapters cannot depend on HTTP server transport"
check_forbidden_import "internal/adapter" "github.com/chinwe/risk-platform/cmd" "adapters cannot depend on cmd entrypoints"

if awk '/type DecisionView struct/,/^}/' internal/model/model.go | grep -E 'json:"(score|hits|featureSnapshot|ruleName|cohort|shadow|tenantTier)' >/dev/null 2>&1; then
  echo "[ARCH_FAIL] DecisionView exposes forbidden internal field in JSON tags"
  FAIL=1
fi

if ! python3 - "${ROOT_DIR}/go.mod" <<'PY'
import re, sys

allowed_direct = {
    "github.com/google/cel-go",
    "gopkg.in/yaml.v3",
    "github.com/redis/rueidis",
}
content = open(sys.argv[1]).read()
in_block = False
unexpected = []
for raw in content.splitlines():
    line = raw.strip()
    if line.startswith("require ("):
        in_block = True
        continue
    if in_block and line == ")":
        in_block = False
        continue
    if line.startswith("require ") and "// indirect" not in line:
        m = re.match(r"require\s+(\S+)\s+\S+", line)
        if m and m.group(1) not in allowed_direct:
            unexpected.append(m.group(1))
    elif in_block and line and not line.startswith("//") and "// indirect" not in line:
        pkg = line.split()[0]
        if pkg not in allowed_direct:
            unexpected.append(pkg)

if unexpected:
    print(f"[ARCH_FAIL] go.mod contains unapproved direct dependencies: {unexpected}")
    sys.exit(1)
PY
then
  FAIL=1
fi

if ! python3 - "${ROOT_DIR}/skills/verify-risk-platform/features" <<'PY'
import os, re, sys

feat_dir = sys.argv[1]
readme_path = os.path.join(feat_dir, "README.md")
if not os.path.exists(readme_path):
    print("[ARCH_FAIL] missing skills/verify-risk-platform/features/README.md")
    sys.exit(1)

readme = open(readme_path).read()
referenced = set(re.findall(r"`([a-z0-9-]+\.md)`", readme))
on_disk = {f for f in os.listdir(feat_dir) if f.endswith(".md") and f != "README.md"}

missing = sorted(referenced - on_disk)
unindexed = sorted(on_disk - referenced)
if missing or unindexed:
    if missing:
        print(f"[ARCH_FAIL] verification feature map references missing files: {missing}")
    if unindexed:
        print(f"[ARCH_FAIL] verification feature files missing from README.md index: {unindexed}")
    sys.exit(1)
PY
then
  FAIL=1
fi

if grep -rnE '// *(Phase|Step) [0-9]+' internal/ cmd/ test/ >/dev/null 2>&1; then
  echo "[ARCH_FAIL] narrating Phase/Step comments found in Go code:"
  grep -rnE '// *(Phase|Step) [0-9]+' internal/ cmd/ test/
  FAIL=1
fi

if ! bash "${ROOT_DIR}/scripts/doc_check.sh"; then
  FAIL=1
fi

if [[ "$FAIL" -ne 0 ]]; then
  exit 1
fi

echo "[ARCH_OK] all structural invariants verified"
