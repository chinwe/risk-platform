# Feature: VSaaS IoT/NVR Device-Side Risk Control (`R-09` / `R-10`)

User-facing path: security VSaaS IoT/NVR device authentication (`device.credential_auth`) and provisioning (`device.provision`) events flow end-to-end from `POST /v1/events/ingest` into 10s-bucketed 10m sliding windows (`dev_cred_fail_sn`, `dev_bind_attempt_cnt_uid`), evaluate against `R-09`/`R-10` with B-end `pro_installer` overrides (`R-09-PRO`/`R-10-PRO`) and feature fallback policies (`FallbackDefault` on `dev_mtls_cert_valid`, `FallbackChallenge` on `dev_rebind_owner_changed`), and classify as `ActionDeviceAccess` (`D1` allow+audit / `D2` fail-closed).

## Drive

Start `bin/risk-service`, ingest `device.credential_auth` (`delta=15`) and `device.provision` (`delta=20`) via `POST /v1/events/ingest`, and evaluate each event as both `consumer` and `pro_installer`:

```bash
curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-dev-cred-1","tenantId":"t_dev","subjectId":"nvr_sn_1","eventType":"device.credential_auth","delta":15}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r09-c","subjectType":"device","subjectId":"nvr_sn_1","tenantId":"t_dev","tenantTier":"consumer","action":"device.credential_auth","eventType":"device.credential_auth","sid":"sid-r09-c","payload":{"result":"fail"},"features":{"dev_cred_fail_distinct_sn_ip":8,"asn_type":"broadband"}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r09-pro","subjectType":"device","subjectId":"nvr_sn_1","tenantId":"t_dev","tenantTier":"pro_installer","action":"device.credential_auth","eventType":"device.credential_auth","sid":"sid-r09-pro","payload":{"result":"fail"},"features":{"dev_cred_fail_distinct_sn_ip":8,"asn_type":"broadband"}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/events/ingest" \
  -H 'Content-Type: application/json' \
  -d '{"eventId":"verify-dev-prov-1","tenantId":"t_dev","subjectId":"u_nvr_1","eventType":"device.provision","delta":20}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r10-c","subjectType":"user","subjectId":"u_nvr_1","tenantId":"t_dev","tenantTier":"consumer","action":"device.provision","eventType":"device.provision","sid":"sid-r10-c","features":{"dev_rebind_owner_changed":false}}'

curl -fsS -X POST "http://127.0.0.1:${PORT}/v1/risk/evaluate" \
  -H 'Content-Type: application/json' \
  -d '{"requestId":"verify-r10-pro","subjectType":"user","subjectId":"u_nvr_1","tenantId":"t_dev","tenantTier":"pro_installer","action":"device.provision","eventType":"device.provision","sid":"sid-r10-pro","features":{"dev_rebind_owner_changed":false}}'
```

## Observable End State

1. `POST /v1/events/ingest` for `device.credential_auth` (`delta=15`) returns `featureKey == "dev_cred_fail_sn"` and `windowSec == 600`; subsequent `consumer` evaluation returns `REJECT` (`DEVICE_RISK`, rule `R-09`) while `pro_installer` returns `PASS` (`R-09-PRO`) without leaking `R-09-PRO` or `tenantTier`.
2. `POST /v1/events/ingest` for `device.provision` (`delta=20`) returns `featureKey == "dev_bind_attempt_cnt_uid"` and `windowSec == 600`; subsequent `consumer` evaluation (with `dev_mtls_cert_valid` omitted -> `FallbackDefault=false`) returns `CHALLENGE` (`DEVICE_RISK`, `method == "webauthn"`, non-empty `alternatives`), while `pro_installer` returns `PASS` (`R-10-PRO` batch commissioning threshold `80`).
3. Omitting `dev_rebind_owner_changed` on `device.provision` triggers `FallbackChallenge` (`effect == "CHALLENGE"` and `feature_fallback_challenge` in `obligations`).
4. `model.ClassifyAction` maps dot- and colon-delimited `device.{provision,register,credential}` actions to `ActionDeviceAccess` (`D1` allow+audit / `D2` fail-closed).
