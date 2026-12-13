#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

EVIDENCE_DIR="${ROOT_DIR}/.verify"
mkdir -p "$EVIDENCE_DIR" bin

STARTED_AT="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"
FAILED_GATE=""
SRV_PID=""

cleanup() {
  if [[ -n "$SRV_PID" ]] && kill -0 "$SRV_PID" 2>/dev/null; then
    kill "$SRV_PID" 2>/dev/null || true
    wait "$SRV_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

write_evidence() {
  local status="$1"
  local tmp="${EVIDENCE_DIR}/evidence.json.tmp.$$"
  cat > "$tmp" <<EOF
{
  "status": "${status}",
  "failed_gate": "${FAILED_GATE}",
  "git_sha": "${GIT_SHA}",
  "started_at": "${STARTED_AT}",
  "finished_at": "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
  "gates": {
    "go_vet": "${GATE_VET:-pending}",
    "arch_check": "${GATE_ARCH:-pending}",
    "unit_race": "${GATE_RACE:-pending}",
    "live_http_surface": "${GATE_HTTP:-pending}",
    "authz_probe_demo": "${GATE_PROBE:-pending}"
  }
}
EOF
  mv "$tmp" "${EVIDENCE_DIR}/evidence.json"
}

run_gate() {
  local name="$1"
  shift
  if ! "$@"; then
    FAILED_GATE="$name"
    write_evidence "fail"
    echo "[VERIFY_FAIL] gate=${name}" >&2
    exit 1
  fi
}

echo "==> [1/5] go vet"
run_gate "go_vet" go vet ./...
GATE_VET="pass"

echo "==> [2/5] arch_check"
run_gate "arch_check" bash "${ROOT_DIR}/scripts/arch_check.sh"
GATE_ARCH="pass"

echo "==> [3/5] go test -race"
run_gate "unit_race" go test -race -count=1 ./...
GATE_RACE="pass"

echo "==> [4/5] build & drive real risk-service HTTP surface"
run_gate "live_http_surface" go build -o "${ROOT_DIR}/bin/risk-service" ./cmd/risk-service
run_gate "live_http_surface" go build -o "${ROOT_DIR}/bin/authz-probe" ./cmd/authz-probe

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
"${ROOT_DIR}/bin/risk-service" -addr="127.0.0.1:${PORT}" -rules-dir="${ROOT_DIR}/configs/rules" >"${EVIDENCE_DIR}/risk-service.log" 2>&1 &
SRV_PID=$!

READY=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/readyz" >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 0.1
done
if [[ "$READY" -ne 1 ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  cat "${EVIDENCE_DIR}/risk-service.log" >&2
  exit 1
fi

EVAL_OUT="${EVIDENCE_DIR}/last_evaluate.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -H 'traceparent: 00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01' \
  -d '{"requestId":"verify-1","idempotencyKey":"verify-idem-1","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-verify-1","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"}}' \
  > "$EVAL_OUT"

DECISION_ID="$(python3 - "$EVAL_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("score", "hits", "R-01", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT", f"expected REJECT, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"unexpected category: {d}"
assert d["degraded"] is False
print(d["decisionId"])
PY
)"

REPLAY_OUT="${EVIDENCE_DIR}/last_replay.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/replay" \
  -H 'Content-Type: application/json' \
  -d "{\"decisionId\":\"${DECISION_ID}\"}" > "$REPLAY_OUT"

python3 - "$REPLAY_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["consistent"] is True, f"replay inconsistent: {d}"
PY

SESSION_OUT="${EVIDENCE_DIR}/last_evaluate_r05.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r05","idempotencyKey":"verify-idem-r05","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-r05","features":{"dbsc_bound":false,"session_ip_asn_changed":true,"session_ja4_changed":true}}' \
  > "$SESSION_OUT"

python3 - "$SESSION_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("score", "hits", "R-05", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT", f"expected REJECT for R-05, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"unexpected category for R-05: {d}"
assert d["degraded"] is False
PY

OAUTH_OUT="${EVIDENCE_DIR}/last_evaluate_r06.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r06","idempotencyKey":"verify-idem-r06","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"oauth.consent","eventType":"oauth.consent","sid":"sid-verify-r06","features":{"oauth_device_code_flow":true,"oauth_app_verified":false,"oauth_high_priv_scope":true}}' \
  > "$OAUTH_OUT"

python3 - "$OAUTH_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("score", "hits", "R-06", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT", f"expected REJECT for R-06, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"unexpected category for R-06: {d}"
assert d["degraded"] is False
PY

FB_DEFAULT_OUT="${EVIDENCE_DIR}/last_evaluate_fb_default.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-fb-default","idempotencyKey":"verify-idem-fb-default","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-fb-default","features":{"session_ip_asn_changed":true,"session_ja4_changed":true}}' \
  > "$FB_DEFAULT_OUT"

python3 - "$FB_DEFAULT_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("score", "hits", "R-05", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT", f"expected REJECT for R-05 fallback default, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"unexpected category for R-05 fallback default: {d}"
assert d["degraded"] is False
PY

FB_CHALLENGE_OUT="${EVIDENCE_DIR}/last_evaluate_fb_challenge.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-fb-challenge","idempotencyKey":"verify-idem-fb-challenge","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-verify-fb-challenge","payload":{"result":"fail"},"features":{"did_account_cnt_7d":4,"asn_type":"idc"}}' \
  > "$FB_CHALLENGE_OUT"

python3 - "$FB_CHALLENGE_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("score", "hits", "R-01", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "CHALLENGE", f"expected CHALLENGE for R-01 fallback challenge, got {d}"
assert d["degraded"] is False
assert "feature_fallback_challenge" in d["obligations"], f"missing obligation: {d}"
assert d["challenge"]["type"] == "mfa" and d["challenge"]["method"] == "default", f"unexpected challenge: {d}"
PY

curl -fsS "http://127.0.0.1:${PORT}/metrics" > "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01",outcome="hit"} 2' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01",outcome="fallback"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-05",outcome="hit"} 2' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-06",outcome="hit"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
GATE_HTTP="pass"

echo "==> [5/5] drive real authz-probe --demo surface"
set +e
"${ROOT_DIR}/bin/authz-probe" --demo > "${EVIDENCE_DIR}/last_probe.md" 2>&1
PROBE_CODE=$?
set -e
if [[ "$PROBE_CODE" -ne 1 ]]; then
  FAILED_GATE="authz_probe_demo"
  write_evidence "fail"
  echo "[VERIFY_FAIL] authz-probe --demo expected exit 1, got ${PROBE_CODE}" >&2
  exit 1
fi
GATE_PROBE="pass"

write_evidence "pass"
echo "[VERIFY_OK] all 5 gates passed; evidence saved to .verify/evidence.json"
