# Feature: OpenID SSF/CAEP Signal Receiver

User-facing path: an IdP, EDR, or browser transmitter pushes an RFC 8417 Security Event Token (SET) via RFC 8935 Push Delivery to `POST /v1/signals/ssf` with `Content-Type: application/secevent+jwt`.

## Drive

Start `bin/risk-service` with `-ssf-hmac-secret=verify-ssf-secret -ssf-issuers=https://idp.example.com`, then POST a signed HS256 CAEP `session-revoked` SET and a tampered SET:

```bash
curl -i -X POST "http://127.0.0.1:${PORT}/v1/signals/ssf" \
  -H 'Content-Type: application/secevent+jwt' \
  --data-raw "${SIGNED_SET}"
```

## Observable End State

1. Valid signed `session-revoked` SET returns HTTP `202` with an empty body.
2. Duplicate `jti` within the TTL returns HTTP `202` without re-emitting revocation actions.
3. Tampered SET signature returns HTTP `400` with JSON `{"err":"authentication_failed",...}`.
4. Wrong `Content-Type` returns HTTP `400` with `invalid_request`; unconfigured receiver returns HTTP `501`.
5. `GET /metrics` exposes `risk_ssf_signals_total{event_type="session-revoked",outcome="accepted"} 1` and `risk_ssf_signals_total{event_type="unknown",outcome="rejected"} 1`.
