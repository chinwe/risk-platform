# Feature: Rule Compile Gates

User-facing path: `risk-service` compiles all YAML rules in `configs/rules/` at startup (fail-fast) and on `SIGHUP` (fail-safe).

## Drive

```bash
go test -race -v ./internal/engine -run 'TestCompileAllProductionRules|TestCompilerGatesAndSandboxEscapes'
```

## Observable End State

1. All 8 production rules (`R-01.yaml`~`R-08.yaml`) compile and pass their embedded `hit`, `miss`, and `boundary` test cases under zero-jitter evaluation.
2. Every gate violation (`E_THREAT_UNKNOWN`, `E_FEATURE_INACTIVE`, `E_EVIDENCE_INSUFFICIENT`, `E_HARDCODED_UID`, `E_JITTER_BYPASS`, `E_REDOS_REGEX`, `E_VAR_UNDECLARED`, `E_ALERT_NO_DEDUP`, `E_ACTION_NO_TTL`, `E_ACTION_ONLY_ALERT`, `E_COMPLIANCE_FACE_SOLE_METHOD`, `E_TESTS_INSUFFICIENT`) and all sandbox escape payloads fail compilation with the expected error code.
3. Face/liveness challenge actions (`face`, `liveness`, `biometric_face`, `face_recognition`) fail with `E_COMPLIANCE_FACE_SOLE_METHOD` unless `alternatives` includes at least one non-biometric method (`passkey`, `totp`, `sms_otp`, `email_otp`, `hardware_key`, `manual_review`, `slider_captcha`).
