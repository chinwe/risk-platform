#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

EVIDENCE_DIR="${ROOT_DIR}/.verify"
mkdir -p "$EVIDENCE_DIR"

RAW_OUT="${EVIDENCE_DIR}/bench_raw.txt"
EVIDENCE_JSON="${EVIDENCE_DIR}/bench-evidence.json"
GIT_SHA="$(git rev-parse --short HEAD 2>/dev/null || echo "unknown")"
NPROC_VAL="$(nproc 2>/dev/null || echo "unknown")"
UPTIME_VAL="$(uptime 2>/dev/null || echo "unknown")"

echo "==> [bench] machine context"
echo "cpus=${NPROC_VAL}"
echo "uptime=${UPTIME_VAL}"

echo "==> [bench] running 5x engine & router benchmarks (-benchmem)"
go test -run=^$ -bench='^Benchmark' -benchmem -count=5 ./internal/engine/... | tee "$RAW_OUT"

python3 - "$RAW_OUT" "$EVIDENCE_JSON" "$GIT_SHA" "$NPROC_VAL" "$UPTIME_VAL" <<'PY'
import datetime
import json
import os
import re
import statistics
import sys

raw_path, out_path, git_sha, nproc_val, uptime_val = sys.argv[1:6]

# ~4x headroom over observed local medians so shared CI runners do not flake
# while 5x-10x latency or allocation regressions are caught deterministically.
CEILINGS = {
    "BenchmarkRuleEngine_Evaluate_R01": {
        "max_ns_per_op": 100000.0,
        "max_allocs_per_op": 850.0,
    },
    "BenchmarkRuleEngine_Evaluate_ProInstallerOverride": {
        "max_ns_per_op": 180000.0,
        "max_allocs_per_op": 1500.0,
    },
    "BenchmarkPolicyRouter_Evaluate_Shadow": {
        "max_ns_per_op": 200000.0,
        "max_allocs_per_op": 1700.0,
    },
    "BenchmarkPolicyRouter_Evaluate_Canary": {
        "max_ns_per_op": 110000.0,
        "max_allocs_per_op": 850.0,
    },
}

line_re = re.compile(
    r"^(Benchmark\S+?)(?:-\d+)?\s+\d+\s+([\d.]+)\s+ns/op\s+([\d.]+)\s+B/op\s+([\d.]+)\s+allocs/op$"
)

samples = {}
with open(raw_path, "r", encoding="utf-8") as f:
    for line in f:
        m = line_re.match(line.strip())
        if not m:
            continue
        name = m.group(1)
        ns = float(m.group(2))
        b_op = float(m.group(3))
        allocs = float(m.group(4))
        samples.setdefault(name, []).append((ns, b_op, allocs))

results = {}
failures = []

print("\n==> [bench] summary (5 runs)")
print(f"{'Benchmark':<52} {'med ns/op':>10} {'min..max ns/op':>18} {'med B/op':>10} {'med allocs':>11} {'gate':>6}")
print("-" * 112)

for name, limits in CEILINGS.items():
    runs = samples.get(name, [])
    if len(runs) < 5:
        failures.append(f"{name}: expected 5 runs, got {len(runs)}")
        results[name] = {
            "runs": len(runs),
            "passed": False,
            "ceiling_ns_per_op": limits["max_ns_per_op"],
            "ceiling_allocs_per_op": limits["max_allocs_per_op"],
        }
        print(f"{name:<52} {'MISSING':>10} {'-':>18} {'-':>10} {'-':>11} {'FAIL':>6}")
        continue

    ns_vals = [r[0] for r in runs]
    b_vals = [r[1] for r in runs]
    a_vals = [r[2] for r in runs]

    med_ns = statistics.median(ns_vals)
    min_ns = min(ns_vals)
    max_ns = max(ns_vals)
    med_b = statistics.median(b_vals)
    min_b = min(b_vals)
    max_b = max(b_vals)
    med_a = statistics.median(a_vals)
    min_a = min(a_vals)
    max_a = max(a_vals)

    ok = True
    if med_ns > limits["max_ns_per_op"]:
        ok = False
        failures.append(f"{name}: median {med_ns:.1f} ns/op exceeds ceiling {limits['max_ns_per_op']:.1f} ns/op")
    if med_a > limits["max_allocs_per_op"]:
        ok = False
        failures.append(f"{name}: median {med_a:.1f} allocs/op exceeds ceiling {limits['max_allocs_per_op']:.1f} allocs/op")

    results[name] = {
        "runs": len(runs),
        "median_ns_per_op": med_ns,
        "min_ns_per_op": min_ns,
        "max_ns_per_op": max_ns,
        "median_b_per_op": med_b,
        "min_b_per_op": min_b,
        "max_b_per_op": max_b,
        "median_allocs_per_op": med_a,
        "min_allocs_per_op": min_a,
        "max_allocs_per_op": max_a,
        "ceiling_ns_per_op": limits["max_ns_per_op"],
        "ceiling_allocs_per_op": limits["max_allocs_per_op"],
        "passed": ok,
    }
    rng = f"{min_ns:.0f}..{max_ns:.0f}"
    print(f"{name:<52} {med_ns:>10.1f} {rng:>18} {med_b:>10.1f} {med_a:>11.1f} {('PASS' if ok else 'FAIL'):>6}")

payload = {
    "status": "pass" if not failures else "fail",
    "git_sha": git_sha,
    "timestamp": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    "machine": {
        "cpus": nproc_val,
        "uptime": uptime_val,
    },
    "runs_per_benchmark": 5,
    "benchmarks": results,
    "failures": failures,
}

tmp_path = f"{out_path}.tmp.{os.getpid()}"
with open(tmp_path, "w", encoding="utf-8") as f:
    json.dump(payload, f, indent=2)
    f.write("\n")
os.replace(tmp_path, out_path)

if failures:
    print("\n[BENCH_FAIL] regression gate violated:", file=sys.stderr)
    for msg in failures:
        print(f"  - {msg}", file=sys.stderr)
    sys.exit(1)

print(f"\n[BENCH_OK] all {len(CEILINGS)} benchmarks within regression ceilings; evidence saved to .verify/bench-evidence.json")
PY
