# Feature: Registration Anti-Abuse Funnel, Dual-Slot Zero-Plaintext OTP & Dynamic Slider Captcha Exemption

## Scope
- `internal/regfunnel`: pure-kernel registration funnel `Manager` and `MemoryStore` implementing zero-plaintext HMAC-SHA256 hashing (`HashTarget`, `HashOTP`), dual-slot OTP grace window (`currHash` + `prevHash`, 60s default grace), 5-attempt burn-on-failure (`ErrOTPBurned`), environment-bound Email->SMS `StageToken` (`rst_*`, bound to `ip24`/`deviceId`), and dynamic slider captcha exemption (`SendSession`, tiered cooldown 30s/60s/120s).
- `internal/adapter/redis/regfunnel_store.go`: atomic Lua `RegFunnelStore` (`risk:reg:otp:{tenant}:{channel}:{targetHash}`, `risk:reg:stage:{tenant}:{token}`, `risk:reg:sess:{tenant}:{token}`).
- `configs/rules/R-14.yaml` & `configs/rules/R-15.yaml`: `R-14` (`REG_SMS_STAGE_BYPASS`, `REJECT`) and `R-15` (`REG_CAPTCHA_REQUIRED`, `CHALLENGE`).
- `internal/service/window_provider.go` & `internal/adapter/redis/provider.go`: per-request live resolution of `reg_stage_valid` (`auth.reg_sms_send`) and `reg_captcha_required` (`auth.reg_email_send`) without stale L1 caching.
- `internal/server/http.go` & `cmd/risk-service/main.go`: `POST /v1/auth/reg/otp/issue`, `POST /v1/auth/reg/otp/verify`, `POST /v1/auth/reg/stage/consume`, `-reg-otp-pepper`, `-reg-stage-ttl`, `-reg-otp-ttl`.

## Verification Criteria
1. `auth.reg_sms_send` without `regStageToken` triggers `R-14` (`REJECT`, `VOLUME_RISK`).
2. `auth.reg_email_send` without `sendSessionToken` and `captcha_verified=false` triggers `R-15` (`CHALLENGE`, `VOLUME_RISK`).
3. `POST /v1/auth/reg/otp/issue` issues an email OTP and returns `sendSessionToken` (`SendCount=1`).
4. `auth.reg_email_send` with the same `sendSessionToken`, email, `ip24`, and `deviceId` is exempt from captcha and evaluates to `PASS`.
5. A second `POST /v1/auth/reg/otp/issue` (`SendCount=2`) flips `auth.reg_email_send` back to `CHALLENGE` (`R-15`).
6. `POST /v1/auth/reg/otp/verify` accepts the previous OTP within the dual-slot grace window (`200`) and issues `regStageToken`.
7. `auth.reg_sms_send` with `regStageToken` + matching `ip24`/`deviceId` evaluates to `PASS`, while drifted `ip24` is blocked (`REJECT`, `R-14`).
8. Five consecutive wrong OTP verification attempts return `429` (`otp_burned`), and a 6th attempt with the real code fails (`401`).
9. `/metrics` exposes `risk_regfunnel_ops_total{op="otp_issued|otp_verified|otp_failed|otp_burned|stage_issued|stage_valid|stage_rejected|captcha_exempt|captcha_required"}`.
