# Feature: DBSC Session Binding & Proof-of-Possession

## Scope
- `internal/dbsc`: pure-kernel W3C DBSC `ES256`/`RS256` PoP JWT verifier, RFC 7638 JWK thumbprint (`Thumbprint`), single-use challenge nonce (`IssueChallenge`), session binding (`RegisterSession`), PoP verification (`VerifyProof`), revocation (`RevokeSession`), and `MemoryStore`.
- `internal/adapter/redis/dbsc_store.go`: atomic Lua `DBSCStore` (`risk:dbsc:chal:{tenant}:{session}:{nonce}`, `risk:dbsc:sess:{tenant}:{session}`).
- `internal/service/window_provider.go` & `internal/adapter/redis/provider.go`: resolves `dbsc_bound` from `DBSCStore` using `ResolveSessionID(req)` (`req.SID` / `payload.sessionId` / `payload.sid`).
- `internal/server/http.go` & `cmd/risk-service/main.go`: `POST /v1/auth/dbsc/{challenge,register,verify,revoke}` and `-dbsc-ttl` / `-dbsc-challenge-ttl`.

## Verification Criteria
1. Unbound `session.refresh` with `session_ip_asn_changed=true` and `session_ja4_changed=true` triggers `R-05` (`REJECT`, `CREDENTIAL_RISK`).
2. `POST /v1/auth/dbsc/challenge` issues a single-use cryptographic `nonce`.
3. `POST /v1/auth/dbsc/register` verifies `ES256`/`RS256` `dbsc+jwt` with embedded `jwk`, computes RFC 7638 `jkt`, binds the session, and rejects replayed nonces (`401`).
4. Subsequent `POST /v1/risk/evaluate` (`session.refresh`) resolves `dbsc_bound=true` and flips to `PASS`.
5. `POST /v1/auth/dbsc/verify` validates PoP against the bound key (`200`) and rejects wrong-key proofs (`401`).
6. `POST /v1/auth/dbsc/revoke` removes binding and flips `R-05` back to `REJECT`.
7. `/metrics` exposes `risk_dbsc_ops_total{op="challenge|register|verify|revoke|replay_blocked|invalid"}`.
