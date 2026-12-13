# Feature: Multi-Tenant & B/C-End Policy Layering

User-facing path: callers pass `tenantTier` (`consumer`, `pro_installer`, `enterprise`) alongside `tenantId` in `POST /v1/risk/evaluate`. Rules declare optional `scope` (`tenant_tiers`, `tenant_ids`), `overrides_rule`, and `compliance_floor` so B-end PRO installers and specific enterprise tenants can override global C-end baselines (such as `R-01` -> `R-01-PRO`) while compile gates block unscoped, chained, mismatched-event, face-only, or compliance-floor-weakening overrides.

## Drive

Send C-end and B-end `pro_installer` `auth.login` failure requests to `bin/risk-service`, inspect `/metrics`, and replay the captured `live_audit.jsonl` with `bin/risk-replay`:

```bash
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-pro-pass","subjectType":"user","subjectId":"u_pro_1","tenantId":"t_pro","tenantTier":"pro_installer","action":"auth.login","eventType":"auth.login","sid":"sid-verify-pro-pass","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":20,"did_account_cnt_7d":3,"asn_type":"broadband"}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-pro-challenge","subjectType":"user","subjectId":"u_pro_2","tenantId":"t_pro","tenantTier":"pro_installer","action":"auth.login","eventType":"auth.login","sid":"sid-verify-pro-challenge","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":20,"did_account_cnt_7d":12,"asn_type":"broadband"}}'

bin/risk-replay --input .verify/live_audit.jsonl --baseline ./configs/rules --candidate ./configs/rules --format json
```

## Observable End State

1. `pro_installer` with `20 / 3 / broadband` overrides `R-01` via `R-01-PRO` and returns `effect == "PASS"` (`degraded == false`), while `20 / 12 / broadband` returns `effect == "CHALLENGE"` (`reasonCategory == "CREDENTIAL_RISK"`).
2. External `DecisionView` JSON never leaks `tenantTier`, `R-01-PRO`, `scope`, `cohort`, `shadow`, `score`, `hits`, or `featureSnapshot`.
3. `GET /metrics` records `risk_rule_eval_total{rule_id="R-01",outcome="skip"} 2` and `risk_rule_eval_total{rule_id="R-01-PRO",outcome="hit"} 1`.
4. `bin/risk-replay` replays all live audit decisions (including `pro_installer` records with `subject.tenantTier`) with exit code `0`, `changed == 0`, and `deterministic == true`.
