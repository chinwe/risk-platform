# Feature: Dual-Track Device Fingerprint Fuzzy Merge & Clone Fork Detection

## Scope
- `internal/devicefp`: pure-kernel `Manager`, `MemoryStore`, and `ScoreSimilarity` implementing slot-weighted Jaccard/overlap (`PopJKT=50`, `SMBIOS=20`, `DiskSN=15`, `MachineGUID=15`, `GPU=10`, default merge threshold `0.70`), benign single-component upgrade fuzzy merge, monotonic counter rollback detection (`counter_rollback`), and short-window 2+ core hardware anchor fork detection (`hardware_fork`).
- `internal/adapter/redis/devicefp_store.go`: atomic Lua `DeviceFPStore` (`risk:devfp:prof:{tenant}:{deviceID}` and `risk:devfp:idx:{tenant}:{slot}:{value}`, 30d TTL).
- `configs/rules/R-16.yaml`: `R-16` (`DEVICE_CLONE_DETECTED`, `auth.login`, `REJECT`, `DEVICE_RISK`).
- `internal/service/window_provider.go` & `internal/adapter/redis/provider.go`: live per-request `Assess` resolution of `dev_clone_suspected` and `dev_fp_similarity` from `payload.deviceId`/`payload.did`/`payload.deviceFingerprint`.
- `internal/server/http.go` & `cmd/risk-service/main.go`: `POST /v1/device/fingerprint/resolve`, `GET /v1/device/fingerprint/{id}`, `-devicefp-merge-threshold`, `-devicefp-fork-window`.

## Verification Criteria
1. `POST /v1/device/fingerprint/resolve` creates a baseline device profile (`dev_*`) with `cloneSuspected: false`.
2. Single-disk replacement (`diskSnHash` changed, `monotonicCounter` incremented) fuzzy-merges to the same `deviceId` (`merged: true`, `similarity >= 0.70`, `cloneSuspected: false`), and `auth.login` evaluates to `PASS`.
3. Monotonic counter rollback (`monotonicCounter < lastCounter` on same `popJkt`) triggers `cloneSuspected: true` (`cloneReason: "counter_rollback"`), and `auth.login` evaluates to `REJECT` (`R-16`, `DEVICE_RISK`).
4. Short-window 2+ core hardware anchor fork (`smbiosHash`, `diskSnHash`, `machineGuidHash` changed on same `popJkt` within `ForkWindow`) triggers `cloneSuspected: true` (`cloneReason: "hardware_fork"`), and `auth.login` evaluates to `REJECT` (`R-16`).
5. `/metrics` exposes `risk_devicefp_ops_total{op="created|matched|merged|clone_counter_rollback|clone_hardware_fork|assessed_clone"}`.
