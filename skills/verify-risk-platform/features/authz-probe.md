# Feature: Authorization Bypass Probe

User-facing path: Security engineer or CI job runs `authz-probe --demo` (or `--src` against staging) to detect cross-tenant IDOR, list leaks, and 403/404 existence leaks.

## Drive

```bash
go build -o bin/authz-probe ./cmd/authz-probe
./bin/authz-probe --demo
```

## Observable End State

1. Exit code is `1` (HIGH/CRITICAL defects detected).
2. Report lists 5 scanned endpoints, 0 uncovered endpoints, 2 `PASS`, 2 `VULNERABLE` (`GET /api/cameras/{cameraId}`, `GET /api/cameras`), and 1 `EXISTENCE_LEAK` (`GET /api/orgs/{orgId}/channels`).
3. The 2 secure endpoints (`GET /api/tenants/{tenantId}/cameras`, `POST /api/exports/{exportId}`) produce zero false positives.
