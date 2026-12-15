# Feature: SSF Asymmetric JWKS Verification, Reverse Signal Loop & Async EventBus

User-facing path: IdPs push `RS256` or `ES256` signed OpenID SSF Security Event Tokens (`CAEP` and `RISC`) to `POST /v1/signals/ssf`. `risk-service` verifies signatures via TTL-cached JWKS (`internal/adapter/jwks` with unknown-`kid` DoS cooldown), synchronously writes signal levels (`caep_challenge` / `risc_compromised`) into `SignalStore` (`MemorySignalStore` or Redis `risk:ssf:{tenant}:{subject}`) with L1 cache invalidation so `POST /v1/risk/evaluate` immediately evaluates `R-11` (`REJECT`) and `R-12` (`CHALLENGE`) on `session.refresh`, and fans out `RevocationEvent` records asynchronously via `AsyncEventBusSink`.

## Drive

Start `bin/risk-service` with `-ssf-jwks-url` (or `-ssf-jwks-file` / `-ssf-hmac-secret`), `-ssf-issuers=https://idp.example.com`, `-ssf-audience=https://risk-service.local/v1/signals/ssf`, and optional `-ssf-eventbus-jsonl`:

```bash
# 1. Push CAEP session-revoked SET (ES256/RS256/HS256)
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "${CAEP_SET}"

# 2. Evaluate session.refresh for the revoked subject -> CHALLENGE (R-12)
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ssf-r12","subjectType":"user","subjectId":"u_verify","tenantId":"default","action":"session.refresh","eventType":"session.refresh","sid":"sid-ssf-r12","features":{}}'

# 3. Push RISC account-compromised SET and evaluate -> REJECT (R-11)
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "${RISC_SET}"

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-ssf-r11","subjectType":"user","subjectId":"u_verify_risc","tenantId":"t_ssf","action":"session.refresh","eventType":"session.refresh","sid":"sid-ssf-r11","features":{}}'
```

## Observable End State

1. `POST /v1/signals/ssf` returns `202 Accepted` for valid `RS256`/`ES256` CAEP and RISC SETs and `400` (`authentication_failed`) for `alg=none`, `HS256` confusion, `<2048`-bit RSA, or tampered signatures.
2. Subsequent `POST /v1/risk/evaluate` (`session.refresh`) flips immediately from `PASS` to `CHALLENGE` (`CREDENTIAL_RISK`, `R-12`) after CAEP `session-revoked` and to `REJECT` (`CREDENTIAL_RISK`, `R-11`) after RISC `account-compromised`.
3. `AsyncEventBusSink` drains `RevocationEvent` records (with `partitionKey` and `eventType`) to `-ssf-eventbus-jsonl`, and `GET /metrics` exposes `risk_ssf_jwks_fetch_total` and `risk_ssf_eventbus_total`.
