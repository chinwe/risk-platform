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
    "authz_probe_demo": "${GATE_PROBE:-pending}",
    "risk_replay_cli": "${GATE_REPLAY:-pending}"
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

echo "==> [1/6] go vet"
run_gate "go_vet" go vet ./...
GATE_VET="pass"

echo "==> [2/6] arch_check"
run_gate "arch_check" bash "${ROOT_DIR}/scripts/arch_check.sh"
GATE_ARCH="pass"

echo "==> [3/6] go test -race"
run_gate "unit_race" go test -race -count=1 ./...
GATE_RACE="pass"

echo "==> [4/6] build & drive real risk-service HTTP surface"
run_gate "live_http_surface" go build -o "${ROOT_DIR}/bin/risk-service" ./cmd/risk-service
run_gate "live_http_surface" go build -o "${ROOT_DIR}/bin/authz-probe" ./cmd/authz-probe
run_gate "live_http_surface" go build -o "${ROOT_DIR}/bin/risk-replay" ./cmd/risk-replay

LIVE_AUDIT_JSONL="${EVIDENCE_DIR}/live_audit.jsonl"
rm -f "$LIVE_AUDIT_JSONL"

SHADOW_CAND_DIR="${EVIDENCE_DIR}/candidate_rules"
rm -rf "$SHADOW_CAND_DIR"
mkdir -p "$SHADOW_CAND_DIR"
cp "${ROOT_DIR}/configs/rules/"*.yaml "$SHADOW_CAND_DIR/"
python3 - "${SHADOW_CAND_DIR}/R-01.yaml" <<'PY'
import sys
p = sys.argv[1]
s = open(p).read()
s = s.replace("decision: REJECT", "decision: CHALLENGE", 1)
s = s.replace("expect: REJECT", "expect: CHALLENGE")
open(p, "w").write(s)
PY

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
ADMIN_PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1]); s.close()')"
"${ROOT_DIR}/bin/risk-service" \
  -addr="127.0.0.1:${PORT}" \
  -admin-addr="127.0.0.1:${ADMIN_PORT}" \
  -admin-token="verify-admin-secret" \
  -rules-dir="${ROOT_DIR}/configs/rules" \
  -candidate-rules-dir="${SHADOW_CAND_DIR}" \
  -candidate-version="v1-shadow" \
  -routing-mode="shadow" \
  -ssf-hmac-secret="verify-ssf-secret" \
  -ssf-issuers="https://idp.example.com" \
  -audit-jsonl="${LIVE_AUDIT_JSONL}" \
  >"${EVIDENCE_DIR}/risk-service.log" 2>&1 &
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
for forbidden in ("tenantTier", "cohort", "shadow", "score", "hits", "R-01", "featureSnapshot"):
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

PRO_PASS_OUT="${EVIDENCE_DIR}/last_evaluate_pro_pass.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-pro-pass","idempotencyKey":"verify-idem-pro-pass","subjectType":"user","subjectId":"u_pro_1","tenantId":"t_pro","tenantTier":"pro_installer","action":"auth.login","eventType":"auth.login","sid":"sid-verify-pro-pass","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":20,"did_account_cnt_7d":3,"asn_type":"broadband"}}' \
  > "$PRO_PASS_OUT"

python3 - "$PRO_PASS_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-01-PRO", "cohort", "shadow", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "PASS", f"expected PASS for pro_installer 20/3, got {d}"
assert d["degraded"] is False
PY

PRO_CHALLENGE_OUT="${EVIDENCE_DIR}/last_evaluate_pro_challenge.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-pro-challenge","idempotencyKey":"verify-idem-pro-challenge","subjectType":"user","subjectId":"u_pro_2","tenantId":"t_pro","tenantTier":"pro_installer","action":"auth.login","eventType":"auth.login","sid":"sid-verify-pro-challenge","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":20,"did_account_cnt_7d":12,"asn_type":"broadband"}}' \
  > "$PRO_CHALLENGE_OUT"

python3 - "$PRO_CHALLENGE_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-01-PRO", "cohort", "shadow", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "CHALLENGE", f"expected CHALLENGE for pro_installer 20/12, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"unexpected category for pro_installer: {d}"
assert d["degraded"] is False
PY

SESSION_OUT="${EVIDENCE_DIR}/last_evaluate_r05.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r05","idempotencyKey":"verify-idem-r05","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-r05","features":{"dbsc_bound":false,"session_ip_asn_changed":true,"session_ja4_changed":true}}' \
  > "$SESSION_OUT"

python3 - "$SESSION_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("cohort", "shadow", "score", "hits", "R-05", "featureSnapshot"):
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
for forbidden in ("cohort", "shadow", "score", "hits", "R-06", "featureSnapshot"):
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
for forbidden in ("cohort", "shadow", "score", "hits", "R-05", "featureSnapshot"):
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
for forbidden in ("cohort", "shadow", "score", "hits", "R-01", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "CHALLENGE", f"expected CHALLENGE for R-01 fallback challenge, got {d}"
assert d["degraded"] is False
assert "feature_fallback_challenge" in d["obligations"], f"missing obligation: {d}"
assert d["challenge"]["type"] == "mfa" and d["challenge"]["method"] == "default", f"unexpected challenge: {d}"
PY

INGEST_BEFORE_OUT="${EVIDENCE_DIR}/last_evaluate_ingest_before.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ing-before","subjectType":"agent","subjectId":"u_ing_verify","tenantId":"t_A","action":"agent.tool_call","eventType":"agent.tool_call","sid":"sid-verify-ing","features":{"agent_sensitive_tool":true,"dpop_bound":true}}' \
  > "$INGEST_BEFORE_OUT"

run_gate "live_http_surface" python3 - "$INGEST_BEFORE_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "PASS", f"expected PASS before event ingest, got {d}"
PY

INGEST_1_OUT="${EVIDENCE_DIR}/last_ingest_1.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-ing-ev-1","tenantId":"t_A","subjectId":"u_ing_verify","eventType":"agent.tool_call","delta":25}' \
  > "$INGEST_1_OUT"

run_gate "live_http_surface" python3 - "$INGEST_1_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["currentCount"] == 25 and d["duplicate"] is False, f"unexpected first ingest result: {d}"
assert d["featureKey"] == "agent_tool_call_cnt_1m" and d["windowSec"] == 60, f"unexpected window metadata: {d}"
PY

INGEST_DUP_OUT="${EVIDENCE_DIR}/last_ingest_dup.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-ing-ev-1","tenantId":"t_A","subjectId":"u_ing_verify","eventType":"agent.tool_call","delta":25}' \
  > "$INGEST_DUP_OUT"

run_gate "live_http_surface" python3 - "$INGEST_DUP_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["currentCount"] == 25 and d["duplicate"] is True, f"unexpected duplicate ingest result: {d}"
PY

INGEST_AFTER_OUT="${EVIDENCE_DIR}/last_evaluate_ingest_after.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ing-after","subjectType":"agent","subjectId":"u_ing_verify","tenantId":"t_A","action":"agent.tool_call","eventType":"agent.tool_call","sid":"sid-verify-ing","features":{"agent_sensitive_tool":true,"dpop_bound":true}}' \
  > "$INGEST_AFTER_OUT"

run_gate "live_http_surface" python3 - "$INGEST_AFTER_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "CHALLENGE" and d["reasonCategory"] == "DEVICE_RISK", f"expected CHALLENGE/DEVICE_RISK after ingest, got {d}"
PY

DEV_CRED_ING_OUT="${EVIDENCE_DIR}/last_ingest_dev_cred.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-dev-cred-1","tenantId":"t_dev","subjectId":"nvr_verify_1","eventType":"device.credential_auth","delta":15}' \
  > "$DEV_CRED_ING_OUT"

run_gate "live_http_surface" python3 - "$DEV_CRED_ING_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["currentCount"] == 15 and d["featureKey"] == "dev_cred_fail_sn" and d["windowSec"] == 600, f"unexpected dev cred ingest: {d}"
PY

DEV_CRED_CONSUMER_OUT="${EVIDENCE_DIR}/last_evaluate_r09_consumer.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r09-consumer","subjectType":"device","subjectId":"nvr_verify_1","tenantId":"t_dev","tenantTier":"consumer","action":"device.credential_auth","eventType":"device.credential_auth","sid":"sid-verify-r09-c","payload":{"result":"fail"},"features":{"dev_cred_fail_distinct_sn_ip":8,"asn_type":"broadband"}}' \
  > "$DEV_CRED_CONSUMER_OUT"

run_gate "live_http_surface" python3 - "$DEV_CRED_CONSUMER_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-09", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT" and d["reasonCategory"] == "DEVICE_RISK", f"expected REJECT/DEVICE_RISK for R-09 consumer, got {d}"
PY

DEV_CRED_PRO_OUT="${EVIDENCE_DIR}/last_evaluate_r09_pro.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r09-pro","subjectType":"device","subjectId":"nvr_verify_1","tenantId":"t_dev","tenantTier":"pro_installer","action":"device.credential_auth","eventType":"device.credential_auth","sid":"sid-verify-r09-p","payload":{"result":"fail"},"features":{"dev_cred_fail_distinct_sn_ip":8,"asn_type":"broadband"}}' \
  > "$DEV_CRED_PRO_OUT"

run_gate "live_http_surface" python3 - "$DEV_CRED_PRO_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-09-PRO", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "PASS", f"expected PASS for R-09-PRO pro_installer, got {d}"
PY

DEV_PROV_ING_OUT="${EVIDENCE_DIR}/last_ingest_dev_prov.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-dev-prov-1","tenantId":"t_dev","subjectId":"u_nvr_verify_1","eventType":"device.provision","delta":20}' \
  > "$DEV_PROV_ING_OUT"

run_gate "live_http_surface" python3 - "$DEV_PROV_ING_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["currentCount"] == 20 and d["featureKey"] == "dev_bind_attempt_cnt_uid" and d["windowSec"] == 600, f"unexpected dev prov ingest: {d}"
PY

DEV_PROV_CONSUMER_OUT="${EVIDENCE_DIR}/last_evaluate_r10_consumer.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r10-consumer","subjectType":"user","subjectId":"u_nvr_verify_1","tenantId":"t_dev","tenantTier":"consumer","action":"device.provision","eventType":"device.provision","sid":"sid-verify-r10-c","features":{"dev_rebind_owner_changed":false}}' \
  > "$DEV_PROV_CONSUMER_OUT"

run_gate "live_http_surface" python3 - "$DEV_PROV_CONSUMER_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-10", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "CHALLENGE" and d["reasonCategory"] == "DEVICE_RISK", f"expected CHALLENGE/DEVICE_RISK for R-10 consumer, got {d}"
assert d["challenge"]["method"] == "webauthn" and len(d["challenge"]["alternatives"]) > 0, f"unexpected challenge: {d}"
PY

DEV_PROV_PRO_OUT="${EVIDENCE_DIR}/last_evaluate_r10_pro.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r10-pro","subjectType":"user","subjectId":"u_nvr_verify_1","tenantId":"t_dev","tenantTier":"pro_installer","action":"device.provision","eventType":"device.provision","sid":"sid-verify-r10-p","features":{"dev_rebind_owner_changed":false}}' \
  > "$DEV_PROV_PRO_OUT"

run_gate "live_http_surface" python3 - "$DEV_PROV_PRO_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-10-PRO", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "PASS", f"expected PASS for R-10-PRO pro_installer, got {d}"
PY

SSF_SET="$(python3 - <<'PY'
import base64, hashlib, hmac, json, time
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
hdr = b64u(json.dumps({"alg": "HS256", "typ": "secevent+jwt"}, separators=(",", ":")).encode())
claims = {
    "iss": "https://idp.example.com",
    "iat": int(time.time()),
    "jti": "verify-ssf-jti-1",
    "aud": "https://risk-service.local/v1/signals/ssf",
    "sub_id": {"format": "iss_sub", "iss": "https://idp.example.com", "sub": "u_verify"},
    "events": {
        "https://schemas.openid.net/secevent/caep/event-type/session-revoked": {
            "reason": "verify_script"
        }
    }
}
payload = b64u(json.dumps(claims, separators=(",", ":")).encode())
signing_input = f"{hdr}.{payload}".encode()
sig = b64u(hmac.new(b"verify-ssf-secret", signing_input, hashlib.sha256).digest())
print(f"{hdr}.{payload}.{sig}")
PY
)"

SSF_OK_CODE="$(curl -sS -o "${EVIDENCE_DIR}/last_ssf_ok.txt" -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "$SSF_SET")"
if [[ "$SSF_OK_CODE" != "202" ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] POST /v1/signals/ssf valid SET expected 202, got ${SSF_OK_CODE}" >&2
  exit 1
fi

SSF_R12_OUT="${EVIDENCE_DIR}/last_evaluate_r12.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ssf-r12","subjectType":"user","subjectId":"u_verify","tenantId":"default","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-r12","features":{}}' \
  > "$SSF_R12_OUT"
run_gate "live_http_surface" python3 - "$SSF_R12_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "CHALLENGE", f"expected CHALLENGE for R-12 after SSF session-revoked, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"expected CREDENTIAL_RISK, got {d}"
PY

SSF_RISC_SET="$(python3 - <<'PY'
import base64, hashlib, hmac, json, time
def b64u(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")
hdr = b64u(json.dumps({"alg": "HS256", "typ": "secevent+jwt"}, separators=(",", ":")).encode())
claims = {
    "iss": "https://idp.example.com",
    "iat": int(time.time()),
    "jti": "verify-ssf-risc-jti-1",
    "aud": "https://risk-service.local/v1/signals/ssf",
    "sub_id": {"format": "opaque", "id": "u_verify_risc", "tenant_id": "t_ssf"},
    "events": {
        "https://schemas.openid.net/secevent/risc/event-type/account-compromised": {
            "reason": "verify_script_risc"
        }
    }
}
payload = b64u(json.dumps(claims, separators=(",", ":")).encode())
signing_input = f"{hdr}.{payload}".encode()
sig = b64u(hmac.new(b"verify-ssf-secret", signing_input, hashlib.sha256).digest())
print(f"{hdr}.{payload}.{sig}")
PY
)"
SSF_RISC_CODE="$(curl -sS -o "${EVIDENCE_DIR}/last_ssf_risc.txt" -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "$SSF_RISC_SET")"
if [[ "$SSF_RISC_CODE" != "202" ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] POST /v1/signals/ssf RISC SET expected 202, got ${SSF_RISC_CODE}" >&2
  exit 1
fi

SSF_R11_OUT="${EVIDENCE_DIR}/last_evaluate_r11.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ssf-r11","subjectType":"user","subjectId":"u_verify_risc","tenantId":"t_ssf","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-r11","features":{}}' \
  > "$SSF_R11_OUT"
run_gate "live_http_surface" python3 - "$SSF_R11_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "REJECT", f"expected REJECT for R-11 after RISC account-compromised, got {d}"
assert d["reasonCategory"] == "CREDENTIAL_RISK", f"expected CREDENTIAL_RISK, got {d}"
PY

SSF_SIG="${SSF_SET##*.}"; if [[ "${SSF_SIG:0:1}" == "A" ]]; then SSF_TAMPERED="${SSF_SET%.*}.Z${SSF_SIG:1}"; else SSF_TAMPERED="${SSF_SET%.*}.A${SSF_SIG:1}"; fi
SSF_BAD_OUT="${EVIDENCE_DIR}/last_ssf_bad.json"
SSF_BAD_CODE="$(curl -sS -o "$SSF_BAD_OUT" -w '%{http_code}' -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "$SSF_TAMPERED")"
if [[ "$SSF_BAD_CODE" != "400" ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] POST /v1/signals/ssf tampered SET expected 400, got ${SSF_BAD_CODE}" >&2
  exit 1
fi
run_gate "live_http_surface" python3 - "$SSF_BAD_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["err"] == "authentication_failed", f"expected authentication_failed, got {d}"
PY

kill -HUP "$SRV_PID"
RELOADED=0
for _ in $(seq 1 30); do
  if curl -fsS "http://127.0.0.1:${PORT}/metrics" | grep -q 'risk_policy_reload_total{outcome="success"} 1'; then
    RELOADED=1
    break
  fi
  sleep 0.1
done
if [[ "$RELOADED" -ne 1 ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] SIGHUP policy reload did not record success=1" >&2
  cat "${EVIDENCE_DIR}/risk-service.log" >&2
  exit 1
fi

curl -fsS "http://127.0.0.1:${PORT}/readyz" >/dev/null

curl -fsS "http://127.0.0.1:${PORT}/metrics" > "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01",outcome="hit"} 2' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01",outcome="skip"} 2' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01",outcome="fallback"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-01-PRO",outcome="hit"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-05",outcome="hit"} 2' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-06",outcome="hit"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-09",outcome="hit"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_rule_eval_total{rule_id="R-10",outcome="hit"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_policy_route_total{cohort="primary"' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_shadow_eval_total{outcome="diff"' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_policy_reload_total{outcome="success"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_ssf_signals_total{event_type="session-revoked",outcome="accepted"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_ssf_signals_total{event_type="unknown",outcome="rejected"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_evaluate_duration_seconds_bucket{le="+Inf"}' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_event_ingest_total{outcome="accepted"} 3' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_event_ingest_total{outcome="duplicate"} 1' "${EVIDENCE_DIR}/last_metrics.txt"
grep -q 'risk_event_ingest_duration_seconds_count 3' "${EVIDENCE_DIR}/last_metrics.txt"
run_gate "live_http_surface" python3 - "${EVIDENCE_DIR}/last_metrics.txt" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
m = re.search(r'^risk_audit_write_total\{outcome="written"\}\s+(\d+)$', text, re.MULTILINE)
assert m is not None and int(m.group(1)) >= 1, f"expected risk_audit_write_total written >= 1 in:\n{text}"
PY

DATA_ADMIN_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${PORT}/admin/v1/policy/routing")"
if [[ "$DATA_ADMIN_CODE" != "404" ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] data-plane /admin/v1/policy/routing expected 404, got ${DATA_ADMIN_CODE}" >&2
  exit 1
fi

ADMIN_UNAUTH_CODE="$(curl -sS -o /dev/null -w '%{http_code}' "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/routing")"
if [[ "$ADMIN_UNAUTH_CODE" != "401" ]]; then
  FAILED_GATE="live_http_surface"
  write_evidence "fail"
  echo "[VERIFY_FAIL] unauthenticated admin GET expected 401, got ${ADMIN_UNAUTH_CODE}" >&2
  exit 1
fi

ADMIN_PUT_OUT="${EVIDENCE_DIR}/last_admin_put.json"
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/routing" \
  -H 'Authorization: Bearer verify-admin-secret' \
  -H 'Content-Type: application/json' \
  -d '{"mode":"canary","canaryPct":100,"actor":"verify","reason":"cutover"}' \
  > "$ADMIN_PUT_OUT"

ADMIN_CANARY_EVAL="${EVIDENCE_DIR}/last_evaluate_admin_canary.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-admin-canary","subjectType":"user","subjectId":"u_admin_verify","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-admin-verify","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"}}' \
  > "$ADMIN_CANARY_EVAL"
run_gate "live_http_surface" python3 - "$ADMIN_CANARY_EVAL" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "CHALLENGE", f"expected CHALLENGE after live canary 100% cutover, got {d}"
PY

ADMIN_RB_OUT="${EVIDENCE_DIR}/last_admin_rollback.json"
curl -fsS -X POST "http://127.0.0.1:${ADMIN_PORT}/admin/v1/policy/rollback" \
  -H 'Authorization: Bearer verify-admin-secret' \
  -H 'Content-Type: application/json' \
  -d '{"actor":"verify","reason":"revert"}' \
  > "$ADMIN_RB_OUT"
run_gate "live_http_surface" python3 - "$ADMIN_RB_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["mode"] == "primary_only", f"expected primary_only after rollback, got {d}"
PY

ADMIN_AFTER_EVAL="${EVIDENCE_DIR}/last_evaluate_admin_rollback.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-admin-after","subjectType":"user","subjectId":"u_admin_verify","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-admin-verify","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"}}' \
  > "$ADMIN_AFTER_EVAL"
run_gate "live_http_surface" python3 - "$ADMIN_AFTER_EVAL" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "REJECT", f"expected REJECT after rollback, got {d}"
PY

curl -fsS "http://127.0.0.1:${PORT}/metrics" > "${EVIDENCE_DIR}/last_metrics_admin.txt"
grep -q 'risk_admin_routing_change_total{action="update",outcome="success"} 1' "${EVIDENCE_DIR}/last_metrics_admin.txt"
grep -q 'risk_admin_routing_change_total{action="rollback",outcome="success"} 1' "${EVIDENCE_DIR}/last_metrics_admin.txt"

DEGRADE_GET_OUT="${EVIDENCE_DIR}/last_admin_degrade_get.json"
curl -fsS "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade"   -H 'Authorization: Bearer verify-admin-secret'   > "$DEGRADE_GET_OUT"
run_gate "live_http_surface" python3 - "$DEGRADE_GET_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effectiveState"] == "NORMAL", f"expected initial NORMAL degrade state, got {d}"
PY

DEGRADE_D2_OUT="${EVIDENCE_DIR}/last_admin_degrade_d2.json"
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade"   -H 'Authorization: Bearer verify-admin-secret'   -H 'Content-Type: application/json'   -d '{"state":"D2","ttlSec":30,"actor":"verify","reason":"drill"}'   > "$DEGRADE_D2_OUT"
run_gate "live_http_surface" python3 - "$DEGRADE_D2_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effectiveState"] == "D2" and d["manualState"] == "D2", f"expected D2 manual state, got {d}"
PY

DEGRADE_EVAL_D2="${EVIDENCE_DIR}/last_evaluate_degrade_d2.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate"   -H 'Content-Type: application/json'   -d '{"requestId":"verify-deg-d2","subjectType":"user","subjectId":"u_deg_verify","tenantId":"t_A","action":"oauth.consent","eventType":"oauth.consent","sid":"sid-deg-d2","features":{"oauth_app_verified":true,"oauth_high_priv_scope":false}}'   > "$DEGRADE_EVAL_D2"
run_gate "live_http_surface" python3 - "$DEGRADE_EVAL_D2" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "REJECT" and d["degraded"] is True, f"expected fail-closed REJECT degraded=true in D2, got {d}"
PY

DEGRADE_NORM_OUT="${EVIDENCE_DIR}/last_admin_degrade_normal.json"
curl -fsS -X PUT "http://127.0.0.1:${ADMIN_PORT}/admin/v1/degrade"   -H 'Authorization: Bearer verify-admin-secret'   -H 'Content-Type: application/json'   -d '{"state":"NORMAL","actor":"verify","reason":"recover"}'   > "$DEGRADE_NORM_OUT"
run_gate "live_http_surface" python3 - "$DEGRADE_NORM_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effectiveState"] == "NORMAL", f"expected NORMAL after recovery, got {d}"
PY

DEGRADE_EVAL_NORM="${EVIDENCE_DIR}/last_evaluate_degrade_normal.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate"   -H 'Content-Type: application/json'   -d '{"requestId":"verify-deg-norm","subjectType":"user","subjectId":"u_deg_verify","tenantId":"t_A","action":"oauth.consent","eventType":"oauth.consent","sid":"sid-deg-norm","features":{"oauth_app_verified":true,"oauth_high_priv_scope":false}}'   > "$DEGRADE_EVAL_NORM"
run_gate "live_http_surface" python3 - "$DEGRADE_EVAL_NORM" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["effect"] == "PASS" and d["degraded"] is False, f"expected PASS degraded=false after recovery, got {d}"
PY

curl -fsS "http://127.0.0.1:${PORT}/metrics" > "${EVIDENCE_DIR}/last_metrics_degrade.txt"
grep -q 'risk_degrade_state{state="NORMAL"} 1' "${EVIDENCE_DIR}/last_metrics_degrade.txt"
grep -q 'risk_admin_degrade_change_total{outcome="success"} 2' "${EVIDENCE_DIR}/last_metrics_degrade.txt"

for i in 1 2 3 4 5; do
  HLL_ING_OUT="${EVIDENCE_DIR}/last_ingest_hll_${i}.json"
  curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
    -H 'Content-Type: application/json' \
    -d "{\"eventId\":\"verify-hll-${i}\",\"tenantId\":\"t_hll\",\"subjectId\":\"u_hll_${i}\",\"eventType\":\"auth.login\",\"distinctGroup\":\"203.0.113.0/24\",\"distinctMember\":\"u_hll_${i}\"}" \
    > "$HLL_ING_OUT"
done
run_gate "live_http_surface" python3 - "${EVIDENCE_DIR}/last_ingest_hll_5.json" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["distinctFeatureKey"] == "login_fail_accounts_ip24" and d["distinctCount"] == 5, f"unexpected HLL ingest: {d}"
PY

HLL_EVAL_OUT="${EVIDENCE_DIR}/last_evaluate_hll_r01.json"
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-hll-r01","subjectType":"user","subjectId":"u_hll_1","tenantId":"t_hll","action":"auth.login","eventType":"auth.login","sid":"sid-hll-r01-0","payload":{"result":"fail","ip24":"203.0.113.0/24"},"features":{"did_account_cnt_7d":1,"asn_type":"idc"}}' \
  > "$HLL_EVAL_OUT"
run_gate "live_http_surface" python3 - "$HLL_EVAL_OUT" <<'PY'
import json, sys
raw = open(sys.argv[1]).read()
for forbidden in ("tenantTier", "R-01", "score", "hits", "featureSnapshot"):
    assert forbidden not in raw, f"wire leaked {forbidden}: {raw}"
d = json.loads(raw)
assert d["effect"] == "REJECT" and d["reasonCategory"] == "CREDENTIAL_RISK", f"expected R-01 REJECT/CREDENTIAL_RISK via HLL, got {d}"
PY

DBSC_PORT="$PORT" run_gate "live_http_surface" python3 - "$PORT" <<'PY'
import base64, sys, json, subprocess, tempfile, time, urllib.request, os

port = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("DBSC_PORT")
base = f"http://127.0.0.1:{port}"

def req_json(path, payload):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return resp.status, json.loads(resp.read().decode())

def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()

# 1. Unbound session triggers R-05 REJECT
st, d = req_json("/v1/risk/evaluate", {
    "requestId": "verify-dbsc-1",
    "subjectType": "user",
    "subjectId": "u_verify_dbsc",
    "tenantId": "t_A",
    "action": "session.refresh",
    "eventType": "session.refresh",
    "sid": "sess-verify-dbsc",
    "features": {"session_ip_asn_changed": True, "session_ja4_changed": True},
})
assert st == 200 and d["effect"] == "REJECT" and d["reasonCategory"] == "CREDENTIAL_RISK", f"expected R-05 REJECT before DBSC, got {d}"

# 2. Issue challenge
st, ch = req_json("/v1/auth/dbsc/challenge", {
    "tenantId": "t_A",
    "sessionId": "sess-verify-dbsc",
    "subjectId": "u_verify_dbsc",
})
assert st == 200 and ch.get("nonce"), f"challenge failed: {ch}"

# 3. Generate P-256 key with openssl and sign ES256 dbsc+jwt
with tempfile.TemporaryDirectory() as td:
    key_pem = os.path.join(td, "ec.pem")
    subprocess.run(["openssl", "ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", key_pem], check=True)
    pub_txt = subprocess.check_output(["openssl", "ec", "-in", key_pem, "-pubout", "-text", "-noout"], stderr=subprocess.DEVNULL).decode()
    hex_bytes = []
    in_pub = False
    for line in pub_txt.splitlines():
        if "pub:" in line:
            in_pub = True
            continue
        if in_pub:
            s = line.strip()
            if not s or s.startswith("ASN1"):
                break
            hex_bytes.extend(b for b in s.split(":") if b)
    raw_pub = bytes(int(b, 16) for b in hex_bytes)
    assert len(raw_pub) == 65 and raw_pub[0] == 4, f"unexpected EC pub len {len(raw_pub)}"
    jwk = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": b64u(raw_pub[1:33]),
        "y": b64u(raw_pub[33:65]),
    }
    hdr = b64u(json.dumps({"alg": "ES256", "typ": "dbsc+jwt", "jwk": jwk}, separators=(",", ":")).encode())
    claims = b64u(json.dumps({"jti": ch["nonce"], "iat": int(time.time())}, separators=(",", ":")).encode())
    signing_input = f"{hdr}.{claims}".encode()
    der_sig = subprocess.check_output(["openssl", "dgst", "-sha256", "-sign", key_pem], input=signing_input)
    # Parse ASN.1 DER SEQUENCE { INTEGER r, INTEGER s }
    assert der_sig[0] == 0x30
    idx = 2
    if der_sig[1] & 0x80:
        idx = 2 + (der_sig[1] & 0x7f)
    assert der_sig[idx] == 0x02
    r_len = der_sig[idx + 1]
    r_bytes = der_sig[idx + 2 : idx + 2 + r_len]
    idx = idx + 2 + r_len
    assert der_sig[idx] == 0x02
    s_len = der_sig[idx + 1]
    s_bytes = der_sig[idx + 2 : idx + 2 + s_len]
    r_fixed = r_bytes.lstrip(b"\x00").rjust(32, b"\x00")[-32:]
    s_fixed = s_bytes.lstrip(b"\x00").rjust(32, b"\x00")[-32:]
    proof = f"{hdr}.{claims}.{b64u(r_fixed + s_fixed)}"

st, reg = req_json("/v1/auth/dbsc/register", {
    "tenantId": "t_A",
    "sessionId": "sess-verify-dbsc",
    "subjectId": "u_verify_dbsc",
    "proof": proof,
})
assert st == 200 and reg.get("bound") is True and reg.get("jkt"), f"register failed: {reg}"

# 4. Evaluate again -> PASS
st, d2 = req_json("/v1/risk/evaluate", {
    "requestId": "verify-dbsc-2",
    "subjectType": "user",
    "subjectId": "u_verify_dbsc",
    "tenantId": "t_A",
    "action": "session.refresh",
    "eventType": "session.refresh",
    "sid": "sess-verify-dbsc",
    "features": {"session_ip_asn_changed": True, "session_ja4_changed": True},
})
assert st == 200 and d2["effect"] == "PASS", f"expected PASS after DBSC register, got {d2}"

# 5. Revoke -> REJECT again
st, rev = req_json("/v1/auth/dbsc/revoke", {
    "tenantId": "t_A",
    "sessionId": "sess-verify-dbsc",
    "subjectId": "u_verify_dbsc",
})
assert st == 200 and rev.get("revoked") is True, f"revoke failed: {rev}"
st, d3 = req_json("/v1/risk/evaluate", {
    "requestId": "verify-dbsc-3",
    "subjectType": "user",
    "subjectId": "u_verify_dbsc",
    "tenantId": "t_A",
    "action": "session.refresh",
    "eventType": "session.refresh",
    "sid": "sess-verify-dbsc",
    "features": {"session_ip_asn_changed": True, "session_ja4_changed": True},
})
assert st == 200 and d3["effect"] == "REJECT", f"expected REJECT after DBSC revoke, got {d3}"

with urllib.request.urlopen(base + "/metrics", timeout=5) as mresp:
    metrics_txt = mresp.read().decode()
assert 'risk_dbsc_ops_total{op="register"} 1' in metrics_txt, "missing risk_dbsc_ops_total register metric"
PY

AGENT_GOV_PORT="$PORT" run_gate "live_http_surface" python3 - "$PORT" <<'PY'
import json, sys, time, urllib.error, urllib.request

port = sys.argv[1]
base = f"http://127.0.0.1:{port}"

def req_json(path, payload=None, method="POST"):
    data = None if payload is None else json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"} if data is not None else {}
    req = urllib.request.Request(base + path, data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

exp = int(time.time()) + 600

st, d_esc = req_json("/v1/risk/evaluate", {
    "requestId": "verify-agent-esc",
    "subjectType": "agent",
    "subjectId": "agent_verify_1",
    "tenantId": "t_A",
    "action": "agent.tool_call",
    "eventType": "agent.tool_call",
    "sid": "sid-verify-agent-esc",
    "payload": {
        "toolName": "delete_nvr_footage",
        "argsHash": "sha256:verify-esc",
        "delegationChain": [
            {"actorId": "u_1", "subjectId": "agent_verify_1", "scopes": ["read:cam"], "expiresAt": exp},
            {"actorId": "agent_bad", "subjectId": "agent_verify_1", "scopes": ["read:cam", "delete:nvr"], "expiresAt": exp},
        ],
    },
    "features": {"agent_sensitive_tool": True, "dpop_bound": True},
})
assert st == 200 and d_esc["effect"] == "REJECT" and d_esc["reasonCategory"] == "CREDENTIAL_RISK", f"expected R-13 REJECT on scope escalation, got {d_esc}"

valid_payload = {
    "toolName": "delete_nvr_footage",
    "argsHash": "sha256:verify-hitl",
    "delegationChain": [
        {"actorId": "u_1", "subjectId": "agent_verify_1", "scopes": ["read:cam", "delete:nvr"], "expiresAt": exp},
        {"actorId": "agent_ok", "subjectId": "agent_verify_1", "scopes": ["delete:nvr"], "expiresAt": exp},
    ],
}
st, d_chal = req_json("/v1/risk/evaluate", {
    "requestId": "verify-agent-chal",
    "subjectType": "agent",
    "subjectId": "agent_verify_1",
    "tenantId": "t_A",
    "action": "agent.tool_call",
    "eventType": "agent.tool_call",
    "sid": "sid-verify-agent-chal",
    "payload": valid_payload,
    "features": {"agent_sensitive_tool": True, "dpop_bound": False, "agent_tool_call_cnt_1m": 1},
})
assert st == 200 and d_chal["effect"] == "CHALLENGE" and d_chal["reasonCategory"] == "DEVICE_RISK", f"expected R-08 CHALLENGE before HITL, got {d_chal}"

st, created = req_json("/v1/agent/approvals", {
    "tenantId": "t_A",
    "subjectId": "agent_verify_1",
    "toolName": "delete_nvr_footage",
    "argsHash": "sha256:verify-hitl",
    "reason": "verify gate cleanup",
})
assert st == 201 and created["status"] == "PENDING", f"expected 201 PENDING approval, got {st} {created}"
aid = created["approvalId"]

st, self_err = req_json("/v1/agent/approvals/approve", {
    "tenantId": "t_A",
    "approvalId": aid,
    "approverId": "agent_verify_1",
})
assert st == 403, f"expected 403 on self-approval, got {st} {self_err}"

st, approved = req_json("/v1/agent/approvals/approve", {
    "tenantId": "t_A",
    "approvalId": aid,
    "approverId": "sec_ops_verify",
})
assert st == 200 and approved["status"] == "APPROVED", f"expected 200 APPROVED, got {st} {approved}"

st, d_pass = req_json("/v1/risk/evaluate", {
    "requestId": "verify-agent-pass",
    "subjectType": "agent",
    "subjectId": "agent_verify_1",
    "tenantId": "t_A",
    "action": "agent.tool_call",
    "eventType": "agent.tool_call",
    "sid": "sid-verify-agent-pass",
    "payload": valid_payload,
    "features": {"agent_sensitive_tool": True, "dpop_bound": False, "agent_tool_call_cnt_1m": 1},
})
assert st == 200 and d_pass["effect"] == "PASS", f"expected PASS after HITL approval, got {d_pass}"

with urllib.request.urlopen(base + "/metrics", timeout=5) as resp:
    metrics_txt = resp.read().decode()
assert 'risk_agent_gov_total{op="chain_escalated"} 1' in metrics_txt, "missing risk_agent_gov_total chain_escalated"
assert 'risk_agent_gov_total{op="hitl_approved"} 1' in metrics_txt, "missing risk_agent_gov_total hitl_approved"
assert 'risk_agent_gov_total{op="hitl_matched"} 1' in metrics_txt, "missing risk_agent_gov_total hitl_matched"
PY


run_gate "live_http_surface" python3 - "http://127.0.0.1:${PORT}" <<'PY'
import json, sys, urllib.error, urllib.request

base = sys.argv[1]

def req_json(path, payload):
    data = json.dumps(payload).encode()
    req = urllib.request.Request(base + path, data=data, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode())

st, d_bypass = req_json("/v1/risk/evaluate", {
    "requestId": "verify-reg-sms-bypass",
    "subjectType": "user",
    "subjectId": "reg_verify_u1",
    "tenantId": "t_A",
    "action": "auth.reg_sms_send",
    "eventType": "auth.reg_sms_send",
    "sid": "sid-verify-reg-1",
    "payload": {"ip24": "203.0.113.0/24", "deviceId": "dev_v1"},
    "features": {},
})
assert st == 200 and d_bypass["effect"] == "REJECT" and d_bypass["reasonCategory"] == "VOLUME_RISK", f"expected R-14 REJECT, got {st} {d_bypass}"

st, d_cap1 = req_json("/v1/risk/evaluate", {
    "requestId": "verify-reg-email-1",
    "subjectType": "user",
    "subjectId": "reg_verify_u1",
    "tenantId": "t_A",
    "action": "auth.reg_email_send",
    "eventType": "auth.reg_email_send",
    "sid": "sid-verify-reg-2",
    "payload": {"email": "verify@example.com", "ip24": "203.0.113.0/24", "deviceId": "dev_v1"},
    "features": {"captcha_verified": False},
})
assert st == 200 and d_cap1["effect"] == "CHALLENGE", f"expected R-15 CHALLENGE on first send, got {st} {d_cap1}"

st, iss1 = req_json("/v1/auth/reg/otp/issue", {
    "tenantId": "t_A",
    "channel": "email",
    "target": "verify@example.com",
    "code": "111222",
    "ip24": "203.0.113.0/24",
    "deviceId": "dev_v1",
})
assert st == 200 and iss1.get("sendSessionToken"), f"expected sendSessionToken, got {st} {iss1}"
sess_tok = iss1["sendSessionToken"]

st, d_exempt = req_json("/v1/risk/evaluate", {
    "requestId": "verify-reg-email-exempt",
    "subjectType": "user",
    "subjectId": "reg_verify_u1",
    "tenantId": "t_A",
    "action": "auth.reg_email_send",
    "eventType": "auth.reg_email_send",
    "sid": "sid-verify-reg-3",
    "payload": {"sendSessionToken": sess_tok, "email": "verify@example.com", "ip24": "203.0.113.0/24", "deviceId": "dev_v1"},
    "features": {"captcha_verified": False},
})
assert st == 200 and d_exempt["effect"] == "PASS", f"expected PASS on exempt resend, got {st} {d_exempt}"

st, ver = req_json("/v1/auth/reg/otp/verify", {
    "tenantId": "t_A",
    "channel": "email",
    "target": "verify@example.com",
    "code": "111222",
    "ip24": "203.0.113.0/24",
    "deviceId": "dev_v1",
})
assert st == 200 and ver.get("verified") is True and ver.get("regStageToken"), f"expected regStageToken, got {st} {ver}"
stage_tok = ver["regStageToken"]

st, d_sms_ok = req_json("/v1/risk/evaluate", {
    "requestId": "verify-reg-sms-ok",
    "subjectType": "user",
    "subjectId": "reg_verify_u1",
    "tenantId": "t_A",
    "action": "auth.reg_sms_send",
    "eventType": "auth.reg_sms_send",
    "sid": "sid-verify-reg-4",
    "payload": {"regStageToken": stage_tok, "ip24": "203.0.113.0/24", "deviceId": "dev_v1"},
    "features": {},
})
assert st == 200 and d_sms_ok["effect"] == "PASS", f"expected PASS with valid regStageToken, got {st} {d_sms_ok}"

st, cons = req_json("/v1/auth/reg/stage/consume", {
    "tenantId": "t_A",
    "regStageToken": stage_tok,
    "ip24": "203.0.113.0/24",
    "deviceId": "dev_v1",
})
assert st == 200 and cons.get("consumed") is True, f"expected stage consume 200, got {st} {cons}"

with urllib.request.urlopen(base + "/metrics", timeout=5) as resp:
    metrics_txt = resp.read().decode()
assert 'risk_regfunnel_ops_total{op="otp_issued"} 1' in metrics_txt, "missing risk_regfunnel_ops_total otp_issued"
assert 'risk_regfunnel_ops_total{op="stage_issued"} 1' in metrics_txt, "missing risk_regfunnel_ops_total stage_issued"
assert 'risk_regfunnel_ops_total{op="captcha_exempt"} 1' in metrics_txt, "missing risk_regfunnel_ops_total captcha_exempt"

# Device fingerprint fuzzy merge & clone detection closed-loop gate
st, dfp1 = req_json("/v1/device/fingerprint/resolve", {
    "tenantId": "t_A",
    "popJkt": "jkt-verify-1",
    "smbiosHash": "smbios-v1",
    "diskSnHash": "disk-v1",
    "machineGuidHash": "mguid-v1",
    "monotonicCounter": 10,
})
assert st == 200 and dfp1.get("deviceId") and dfp1.get("cloneSuspected") is False, f"expected clean baseline resolve, got {st} {dfp1}"
dev_fp_id = dfp1["deviceId"]

st, dfp2 = req_json("/v1/device/fingerprint/resolve", {
    "tenantId": "t_A",
    "popJkt": "jkt-verify-1",
    "smbiosHash": "smbios-v1",
    "diskSnHash": "disk-v2",
    "machineGuidHash": "mguid-v1",
    "monotonicCounter": 11,
})
assert st == 200 and dfp2.get("deviceId") == dev_fp_id and dfp2.get("merged") is True and dfp2.get("cloneSuspected") is False, f"expected fuzzy merge, got {st} {dfp2}"

st, d_dfp_pass = req_json("/v1/risk/evaluate", {
    "requestId": "verify-devfp-pass",
    "subjectType": "user",
    "subjectId": "u_dfp_verify",
    "tenantId": "t_A",
    "action": "auth.login",
    "eventType": "auth.login",
    "sid": "sid-verify-dfp-1",
    "payload": {"deviceId": dev_fp_id},
    "features": {"asn_type": "broadband"},
})
assert st == 200 and d_dfp_pass["effect"] == "PASS", f"expected PASS after fuzzy merge, got {st} {d_dfp_pass}"

st, dfp3 = req_json("/v1/device/fingerprint/resolve", {
    "tenantId": "t_A",
    "popJkt": "jkt-verify-1",
    "smbiosHash": "smbios-v1",
    "diskSnHash": "disk-v2",
    "machineGuidHash": "mguid-v1",
    "monotonicCounter": 5,
})
assert st == 200 and dfp3.get("cloneSuspected") is True and dfp3.get("cloneReason") == "counter_rollback", f"expected counter_rollback, got {st} {dfp3}"

st, d_dfp_rej = req_json("/v1/risk/evaluate", {
    "requestId": "verify-devfp-rej",
    "subjectType": "user",
    "subjectId": "u_dfp_verify",
    "tenantId": "t_A",
    "action": "auth.login",
    "eventType": "auth.login",
    "sid": "sid-verify-dfp-2",
    "payload": {"deviceId": dev_fp_id},
    "features": {"asn_type": "broadband"},
})
assert st == 200 and d_dfp_rej["effect"] == "REJECT" and d_dfp_rej["reasonCategory"] == "DEVICE_RISK", f"expected R-16 REJECT, got {st} {d_dfp_rej}"

with urllib.request.urlopen(base + "/metrics", timeout=5) as resp:
    metrics_txt2 = resp.read().decode()
assert 'risk_devicefp_ops_total{op="merged"} 1' in metrics_txt2, "missing risk_devicefp_ops_total merged"
assert 'risk_devicefp_ops_total{op="clone_counter_rollback"} 1' in metrics_txt2, "missing risk_devicefp_ops_total clone_counter_rollback"

st, sg_no_grant = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-no-grant",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-1",
    "payload": {"targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01"},
})
assert st == 200 and sg_no_grant["effect"] == "REJECT" and sg_no_grant["reasonCategory"] == "CREDENTIAL_RISK", f"expected R-17 REJECT without grant, got {st} {sg_no_grant}"

st, sg_grant = req_json("/v1/space/grants", {
    "customerTenantId": "t_cust",
    "spaceId": "sp_v1",
    "granteeSubjectId": "op_verify_1",
    "granteeTenantId": "t_pro",
    "scopes": ["live_view"],
    "ttlSec": 1800,
})
assert st == 201 and sg_grant.get("grantId", "").startswith("grant_"), f"expected 201 grant, got {st} {sg_grant}"
sg_grant_id = sg_grant["grantId"]

st, sg_with_grant = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-with-grant",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-2",
    "payload": {"targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01"},
})
assert st == 200 and sg_with_grant["effect"] == "PASS", f"expected PASS with grant, got {st} {sg_with_grant}"

st, sg_priv_off = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-priv-off",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-3",
    "payload": {"targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01", "privacyMaskOff": True},
})
assert st == 200 and sg_priv_off["effect"] == "REJECT", f"expected REJECT on unapproved privacyMaskOff, got {st} {sg_priv_off}"

for i in range(1, 21):
    st, ing_cam = req_json("/v1/events/ingest", {
        "eventId": f"verify-sg-cam-{i:02d}",
        "tenantId": "t_pro",
        "subjectId": "op_verify_1",
        "eventType": "video.live_view",
        "delta": 1,
        "distinctGroup": "op_verify_1",
        "distinctMember": f"cam_{i:02d}",
    })
    assert st == 200, f"expected 200 on video.live_view ingest {i}, got {st} {ing_cam}"

st, sg_bulk_cend = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-bulk-cend",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "tenantTier": "",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-4",
    "payload": {"operatorId": "op_verify_1", "targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01"},
})
assert st == 200 and sg_bulk_cend["effect"] == "CHALLENGE" and sg_bulk_cend["reasonCategory"] == "VOLUME_RISK", f"expected R-18 CHALLENGE for C-end bulk snooping, got {st} {sg_bulk_cend}"

st, sg_bulk_pro = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-bulk-pro",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "tenantTier": "pro_installer",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-5",
    "payload": {"operatorId": "op_verify_1", "targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01"},
})
assert st == 200 and sg_bulk_pro["effect"] == "PASS", f"expected PASS for pro_installer at 20 distinct cams, got {st} {sg_bulk_pro}"

st, sg_rev = req_json("/v1/space/grants/revoke", {
    "customerTenantId": "t_cust",
    "grantId": sg_grant_id,
})
assert st == 200 and sg_rev.get("revoked") is True, f"expected 200 revoked grant, got {st} {sg_rev}"

st, sg_after_rev = req_json("/v1/risk/evaluate", {
    "requestId": "verify-sg-after-rev",
    "subjectType": "user",
    "subjectId": "op_verify_1",
    "tenantId": "t_pro",
    "action": "video.live_view",
    "eventType": "video.live_view",
    "sid": "sid-verify-sg-6",
    "payload": {"targetTenantId": "t_cust", "spaceId": "sp_v1", "cameraSn": "cam_01"},
})
assert st == 200 and sg_after_rev["effect"] == "REJECT", f"expected REJECT after grant revoke, got {st} {sg_after_rev}"

with urllib.request.urlopen(base + "/metrics", timeout=5) as resp:
    metrics_txt3 = resp.read().decode()
for needle in (
    'risk_spaceguard_ops_total{op="grant_created"} 1',
    'risk_spaceguard_ops_total{op="grant_revoked"} 1',
    'risk_spaceguard_ops_total{op="cross_tenant_allowed"} 3',
    'risk_spaceguard_ops_total{op="cross_tenant_denied"} 3',
):
    assert needle in metrics_txt3, f"missing {needle} in /metrics"
PY

kill -TERM "$SRV_PID" 2>/dev/null || true
wait "$SRV_PID" 2>/dev/null || true
SRV_PID=""
GATE_HTTP="pass"

echo "==> [5/6] drive real authz-probe --demo surface"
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

echo "==> [6/6] drive real risk-replay CLI surface"
REPLAY_INPUT="${EVIDENCE_DIR}/replay_input.jsonl"
cat > "$REPLAY_INPUT" <<'JSONL'
{"decisionId":"snap-1","eventType":"auth.login","subject":{"type":"user","id":"u1","tenantId":"t_A"},"eventSnapshot":{"sid":"sid-1","payload":{"result":"fail"}},"featureSnapshot":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"},"decidedAtMillis":1700000000000}
{"decisionId":"snap-2","eventType":"auth.login","subject":{"type":"user","id":"u2","tenantId":"t_A"},"eventSnapshot":{"sid":"sid-2","payload":{"result":"fail"}},"featureSnapshot":{"login_fail_accounts_ip24":4,"did_account_cnt_7d":2,"asn_type":"broadband"},"decidedAtMillis":1700000001000}
{"decisionId":"snap-3","eventType":"auth.login","subject":{"type":"user","id":"u3","tenantId":"t_A"},"eventSnapshot":{"sid":"sid-3","payload":{"result":"ok"}},"featureSnapshot":{"login_fail_accounts_ip24":0,"did_account_cnt_7d":1,"asn_type":"broadband"},"decidedAtMillis":1700000002000}
JSONL

CAND_DIR="${EVIDENCE_DIR}/candidate_rules"
rm -rf "$CAND_DIR"
mkdir -p "$CAND_DIR"
cp "${ROOT_DIR}/configs/rules/"*.yaml "$CAND_DIR/"
cat > "${CAND_DIR}/R-99-CANDIDATE.yaml" <<'YAML'
id: R-99
name: CANDIDATE_STRICT_LOGIN_REJECT
version: 1
status: active
owner: risk-team
threats: [AT1-2.1]
when:
  event: auth.login
  filter: "payload.result == 'fail'"
features:
  - login_fail_accounts_ip24
  - did_account_cnt_7d
expr: "jgte(login_fail_accounts_ip24, 2) and jgte(did_account_cnt_7d, 1)"
priority: 95
score: 80
decision: REJECT
short_circuit: true
category: CREDENTIAL_RISK
evidence_required: 2
action:
  - suspend_action: { action: auth.login, duration: 15m, scope: ip24 }
tests:
  - name: hit
    kind: hit
    given: { login_fail_accounts_ip24: 4, did_account_cnt_7d: 2 }
    expect: REJECT
  - name: miss
    kind: miss
    given: { login_fail_accounts_ip24: 1, did_account_cnt_7d: 1 }
    expect: PASS
  - name: boundary
    kind: boundary
    given: { login_fail_accounts_ip24: 2, did_account_cnt_7d: 1 }
    expect: REJECT
YAML

REPLAY_SAME_OUT="${EVIDENCE_DIR}/last_replay_same.json"
set +e
"${ROOT_DIR}/bin/risk-replay" --input "$REPLAY_INPUT" --baseline "${ROOT_DIR}/configs/rules" --candidate "${ROOT_DIR}/configs/rules" --format json > "$REPLAY_SAME_OUT"
SAME_CODE=$?
set -e
if [[ "$SAME_CODE" -ne 0 ]]; then
  FAILED_GATE="risk_replay_cli"
  write_evidence "fail"
  echo "[VERIFY_FAIL] risk-replay identical expected exit 0, got ${SAME_CODE}" >&2
  exit 1
fi
run_gate "risk_replay_cli" python3 - "$REPLAY_SAME_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["changed"] == 0, f"expected changed=0, got {d}"
assert d["gatePassed"] is True, f"expected gatePassed=true, got {d}"
assert d["deterministic"] is True, f"expected deterministic=true, got {d}"
PY

REPLAY_STRICT_OUT="${EVIDENCE_DIR}/last_replay_strict.json"
set +e
"${ROOT_DIR}/bin/risk-replay" --input "$REPLAY_INPUT" --baseline "${ROOT_DIR}/configs/rules" --candidate "$CAND_DIR" --max-new-reject-rate 0.01 --format json > "$REPLAY_STRICT_OUT"
STRICT_CODE=$?
set -e
if [[ "$STRICT_CODE" -ne 1 ]]; then
  FAILED_GATE="risk_replay_cli"
  write_evidence "fail"
  echo "[VERIFY_FAIL] risk-replay stricter expected exit 1, got ${STRICT_CODE}" >&2
  exit 1
fi
run_gate "risk_replay_cli" python3 - "$REPLAY_STRICT_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["gatePassed"] is False, f"expected gatePassed=false, got {d}"
assert d["newRejectCount"] >= 1, f"expected newRejectCount>=1, got {d}"
assert d["ifcr"] > 0, f"expected ifcr>0, got {d}"
PY

REPLAY_LIVE_OUT="${EVIDENCE_DIR}/last_replay_live_audit.json"
set +e
"${ROOT_DIR}/bin/risk-replay" --input "$LIVE_AUDIT_JSONL" --baseline "${ROOT_DIR}/configs/rules" --candidate "${ROOT_DIR}/configs/rules" --format json > "$REPLAY_LIVE_OUT"
LIVE_CODE=$?
set -e
if [[ "$LIVE_CODE" -ne 0 ]]; then
  FAILED_GATE="risk_replay_cli"
  write_evidence "fail"
  echo "[VERIFY_FAIL] risk-replay live audit JSONL expected exit 0, got ${LIVE_CODE}" >&2
  exit 1
fi
run_gate "risk_replay_cli" python3 - "$REPLAY_LIVE_OUT" <<'PY'
import json, sys
d = json.loads(open(sys.argv[1]).read())
assert d["total"] >= 7, f"expected total>=7 from live audit JSONL, got {d}"
assert d["changed"] == 0, f"expected changed=0 from live audit JSONL, got {d}"
assert d["deterministic"] is True, f"expected deterministic=true from live audit JSONL, got {d}"
PY
GATE_REPLAY="pass"

write_evidence "pass"
echo "[VERIFY_OK] all 6 gates passed; evidence saved to .verify/evidence.json"
