# Feature: VSaaS Video Plane Cross-Tenant Space Isolation Guard & Bulk Camera Snooping Defense

## Scope
- `internal/spaceguard`: pure-kernel `Manager`, `MemoryStore`, `InstallerGrant`, `AccessCheck`, and `Assess` enforcing cross-tenant space isolation, temporary PRO installer grants (`grant_*`), scope checks (`live_view` / `privacy_control`), `allowedCameraSns` whitelist, expiration, and immediate revocation.
- `internal/adapter/redis/space_grant_store.go`: atomic Lua `SpaceGrantStore` (`risk:space:grant:{customerTenant}:{grantID}` and `risk:space:grant:idx:{customerTenant}:{spaceID}:{granteeSubjectID}`).
- `internal/feature/window_registry.go`: `video.live_view` 10m sliding window (`video_live_view_cnt_10m`) and 1m-bucketed 10m HLL (`video_distinct_cam_uid_10m`).
- `configs/rules/R-17.yaml`, `R-18.yaml`, `R-18-PRO.yaml`: `R-17` (`SPACE_CROSS_TENANT_ACCESS_VIOLATION`, `REJECT`), `R-18` (`VIDEO_BULK_CAMERA_SNOOPING`, `CHALLENGE` at >= 15 distinct cameras or cross-tenant `privacyMaskOff`), and `R-18-PRO` (`pro_installer` override raising bulk threshold to 40).
- `internal/server/http.go` & `cmd/risk-service/main.go`: `POST /v1/space/grants`, `POST /v1/space/grants/revoke`, `GET /v1/space/grants/{id}`, and `-space-grant-ttl` (`SPACE_GRANT_TTL`).

## Verification Criteria
1. Cross-tenant `video.live_view` without a customer grant evaluates to `REJECT` (`R-17`, `CREDENTIAL_RISK`).
2. `POST /v1/space/grants` issues a `201` temporary grant (`live_view`), flipping cross-tenant `video.live_view` to `PASS`.
3. Cross-tenant `video.live_view` with `privacyMaskOff: true` when the grant only has `live_view` evaluates to `REJECT` (`R-17`).
4. Ingesting 20 distinct `cameraSn` values on `video.live_view` triggers `CHALLENGE` (`R-18`) for default C-end tenants while `pro_installer` evaluates to `PASS` (`R-18-PRO` threshold 40).
5. `POST /v1/space/grants/revoke` immediately flips cross-tenant `video.live_view` back to `REJECT` (`R-17`).
6. `/metrics` exposes `risk_spaceguard_ops_total{op="grant_created|grant_revoked|cross_tenant_allowed|cross_tenant_denied"}`.
