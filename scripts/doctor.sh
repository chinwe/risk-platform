#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> [doctor] toolchain"
go version

echo "==> [doctor] git state"
echo "branch=$(git branch --show-current) sha=$(git rev-parse --short HEAD)"
if [[ -n "$(git status --porcelain)" ]]; then
  echo "worktree=dirty"
else
  echo "worktree=clean"
fi

echo "==> [doctor] skill frontmatter"
python3 - "${ROOT_DIR}/skills/verify-risk-platform/SKILL.md" <<'PY'
import sys
text = open(sys.argv[1]).read()
assert text.startswith("---\n"), "SKILL.md missing YAML frontmatter"
fm = text.split("---\n", 2)[1]
assert "name:" in fm and "description:" in fm, "SKILL.md frontmatter requires name and description"
print("[SKILL_OK] verify-risk-platform/SKILL.md frontmatter valid")
PY

echo "==> [doctor] arch_check"
bash "${ROOT_DIR}/scripts/arch_check.sh"

echo "[DOCTOR_OK] workspace ready for poteto-mode development"
