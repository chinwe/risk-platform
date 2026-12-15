# Feature: HLL Distinct Cardinality Ingest & Evaluation Closed Loop

User-facing path: callers emit events with optional `distinctGroup` and `distinctMember` to `POST /v1/events/ingest` to update 1m-bucketed HyperLogLog distinct cardinality (`RedisHLLWindowAddLua` in Redis mode or `feature.MemoryWindowStore.AddHLL` in standalone mode), and `POST /v1/risk/evaluate` resolves the HLL group from `payload` (`ip24`/`ip`) via `RedisHLLWindowCountLua` / `CountHLL` so `R-01` (`login_fail_accounts_ip24`), `R-02` (`sms_distinct_phone_ip`), and `R-09` (`dev_cred_fail_distinct_sn_ip`) trigger without caller-supplied synthetic cardinality.

## Drive

Start `bin/risk-service`, ingest 5 distinct `auth.login` accounts on `203.0.113.0/24` via `POST /v1/events/ingest`, and evaluate `auth.login` with `payload.ip24` omitting `login_fail_accounts_ip24` to confirm `R-01` triggers `REJECT` (`CREDENTIAL_RISK`):

```bash
for i in 1 2 3 4 5; do
  curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
    -H 'Content-Type: application/json' \
    -d "{\"eventId\":\"verify-hll-${i}\",\"tenantId\":\"t_hll\",\"subjectId\":\"u_hll_${i}\",\"eventType\":\"auth.login\",\"distinctGroup\":\"203.0.113.0/24\",\"distinctMember\":\"u_hll_${i}\"}"
done

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-hll-r01","subjectType":"user","subjectId":"u_hll_1","tenantId":"t_hll","action":"auth.login","eventType":"auth.login","sid":"sid-hll-r01-0","payload":{"result":"fail","ip24":"203.0.113.0/24"},"features":{"did_account_cnt_7d":1,"asn_type":"idc"}}'
```

## Observable End State

1. The 5th `POST /v1/events/ingest` returns `200` with `distinctFeatureKey == "login_fail_accounts_ip24"` and `distinctCount == 5`.
2. `POST /v1/risk/evaluate` returns `effect == "REJECT"` and `reasonCategory == "CREDENTIAL_RISK"` (rule `R-01`) without caller-supplied `login_fail_accounts_ip24`.
3. Unit and E2E tests additionally verify Redis Cluster `{tenant:group:featureKey}` hash-tag bucket alignment, HLL deduplication, L1 cache isolation across `/24` groups, group-based L1 cache invalidation, and `R-09` (`device.credential_auth`) `PASS -> REJECT` over stateful RESP2 TCP.
