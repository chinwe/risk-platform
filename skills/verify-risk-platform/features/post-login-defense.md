# Feature: Post-Login Defense

User-facing path: IdP, OAuth broker, recovery service, and MCP gateway call `POST /v1/risk/evaluate` for `session.refresh` (`R-05`), `oauth.consent` (`R-06`), `auth.recovery` (`R-07`), and `agent.tool_call` (`R-08`).

## Drive

```bash
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r05","idempotencyKey":"verify-idem-r05","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"session.refresh","eventType":"session.refresh","sid":"sid-verify-r05","features":{"dbsc_bound":false,"session_ip_asn_changed":true,"session_ja4_changed":true}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r06","idempotencyKey":"verify-idem-r06","subjectType":"user","subjectId":"u_verify","tenantId":"t_A","action":"oauth.consent","eventType":"oauth.consent","sid":"sid-verify-r06","features":{"oauth_device_code_flow":true,"oauth_app_verified":false,"oauth_high_priv_scope":true}}'

go test -race -v ./internal/engine -run 'TestPostLoginDefenseRulesR05ToR08'
go test -race -v ./internal/degrade -run 'TestClassifyActionPostLoginDegradePolicy'
```

## Observable End State

1. `session.refresh` with unbound DBSC and dual IP/ASN + JA4 drift returns HTTP `200`, `effect == "REJECT"`, `reasonCategory == "CREDENTIAL_RISK"`, `degraded == false`, with zero leakage of `score`, `hits`, `R-05`, or `featureSnapshot`.
2. `oauth.consent` on an unverified Device Code app requesting high-privilege scope returns HTTP `200`, `effect == "REJECT"`, `reasonCategory == "CREDENTIAL_RISK"`, `degraded == false`, with zero leakage of `score`, `hits`, `R-06`, or `featureSnapshot`.
3. `GET /metrics` increments `risk_rule_eval_total{rule_id="R-05",outcome="hit"}` and `risk_rule_eval_total{rule_id="R-06",outcome="hit"}`.
4. `auth.recovery`, `auth.mfa.reset`, `oauth.device_code`, `oauth.consent`, and `agent.tool_call` classify as `SENSITIVE` (fail-closed in `D1`/`D2`), while `session.refresh` classifies as `ENTRY`.
