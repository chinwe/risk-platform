# Feature: Evaluate and Replay

User-facing path: IdP / Gateway calls `POST /v1/risk/evaluate` with a login failure event, then an auditor calls `POST /v1/risk/replay` with the returned `decisionId`.

## Drive

```bash
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"j-1","idempotencyKey":"j-idem-1","subjectType":"user","subjectId":"u_1","tenantId":"t_A","action":"auth.login","eventType":"auth.login","sid":"sid-1","payload":{"result":"fail"},"features":{"login_fail_accounts_ip24":25,"did_account_cnt_7d":4,"asn_type":"idc"}}'
```

Then pass the returned `decisionId` to `POST /v1/risk/replay`.

## Observable End State

1. Evaluate returns HTTP `200`, `effect == "REJECT"`, `reasonCategory == "CREDENTIAL_RISK"`, `degraded == false`.
2. Raw JSON body contains none of `score`, `hits`, `R-01`, or `featureSnapshot`.
3. Replay returns HTTP `200` with `"consistent": true`.
4. `GET /metrics` contains `risk_rule_eval_total{rule_id="R-01",outcome="hit"} 2`.
