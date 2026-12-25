#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

python3 - "$ROOT_DIR" <<'PY'
import glob
import os
import re
import sys

root = sys.argv[1]
doc_path = os.path.join(root, "docs", "ARCHITECTURE.md")
if not os.path.exists(doc_path):
    print("[DOC_FAIL] missing docs/ARCHITECTURE.md")
    sys.exit(1)

doc = open(doc_path, encoding="utf-8").read()
errors = []

# 1. Built-in rules in configs/rules/*.yaml
rule_ids = []
for p in sorted(glob.glob(os.path.join(root, "configs", "rules", "*.yaml"))):
    txt = open(p, encoding="utf-8").read()
    m = re.search(r"^id:\s*(\S+)", txt, re.M)
    if m:
        rule_ids.append(m.group(1))
missing_rules = [rid for rid in rule_ids if f"`{rid}`" not in doc]
if missing_rules:
    errors.append(f"rules missing from docs/ARCHITECTURE.md: {missing_rules}")

# 2. HTTP endpoints in internal/server/{http,admin}.go
routes = []
for rel in ("internal/server/http.go", "internal/server/admin.go"):
    txt = open(os.path.join(root, rel), encoding="utf-8").read()
    for m in re.finditer(r'HandleFunc\(\s*"([A-Z]+ /[^"]+)"', txt):
        routes.append(m.group(1))
missing_routes = [r for r in routes if r not in doc]
if missing_routes:
    errors.append(f"HTTP routes missing from docs/ARCHITECTURE.md: {missing_routes}")

# 3. CLI flags in cmd/risk-service/main.go
main_txt = open(os.path.join(root, "cmd", "risk-service", "main.go"), encoding="utf-8").read()
flags = re.findall(r'flag\.(?:String|Int|Bool|Float64|Duration)\(\s*"([^"]+)"', main_txt)
missing_flags = [f"-{fl}" for fl in flags if f"`-{fl}`" not in doc]
if missing_flags:
    errors.append(f"risk-service CLI flags missing from docs/ARCHITECTURE.md: {missing_flags}")

# 4. Prometheus metrics in internal/
metrics = set()
for dirpath, _, filenames in os.walk(os.path.join(root, "internal")):
    for fn in filenames:
        if not fn.endswith(".go") or fn.endswith("_test.go"):
            continue
        txt = open(os.path.join(dirpath, fn), encoding="utf-8").read()
        for m in re.finditer(r"# TYPE (risk_[a-z0-9_]+)\s", txt):
            metrics.add(m.group(1))
        for m in re.finditer(r'\.Render\(\s*"(risk_[a-z0-9_]+)"', txt):
            metrics.add(m.group(1))
missing_metrics = sorted(m for m in metrics if f"`{m}`" not in doc)
if missing_metrics:
    errors.append(f"Prometheus metrics missing from docs/ARCHITECTURE.md: {missing_metrics}")

# 5. E2E test scenarios in test/e2e/e2e_test.go
e2e_txt = open(os.path.join(root, "test", "e2e", "e2e_test.go"), encoding="utf-8").read()
e2e_tests = re.findall(r"^func (TestE2E[A-Za-z0-9_]*)\(", e2e_txt, re.M)
missing_e2e = [t for t in e2e_tests if f"`{t}`" not in doc]
if missing_e2e:
    errors.append(f"E2E tests missing from docs/ARCHITECTURE.md: {missing_e2e}")

if errors:
    for err in errors:
        print(f"[DOC_FAIL] {err}")
    sys.exit(1)

print(
    f"[DOC_OK] docs/ARCHITECTURE.md synced "
    f"(rules={len(rule_ids)}, routes={len(routes)}, flags={len(flags)}, "
    f"metrics={len(metrics)}, e2e={len(e2e_tests)})"
)
PY
