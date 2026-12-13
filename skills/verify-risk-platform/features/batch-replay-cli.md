# Feature: Batch Historical Replay & iFCR Gate CLI

User-facing path: Risk engineer or CI release gate runs `risk-replay` against a JSONL snapshot of historical `model.Decision` records, comparing a baseline rule directory against a candidate rule directory to quantify `iFCR`, transition matrices, shadow/active rule hit deltas, determinism, and P50/P95/P99 candidate latency.

## Drive

```bash
go build -o bin/risk-replay ./cmd/risk-replay
./bin/risk-replay --input .verify/replay_input.jsonl --baseline configs/rules --candidate configs/rules --format json
./bin/risk-replay --input .verify/replay_input.jsonl --baseline configs/rules --candidate .verify/candidate_rules --max-new-reject-rate 0.01 --format json
```

## Observable End State

1. Identical baseline and candidate directories exit `0` with `changed == 0`, `ifcr == 0`, `deterministic == true`, and `gatePassed == true`.
2. A stricter candidate directory that causes `PASS -> REJECT` transitions above `--max-new-reject-rate` exits `1` with `gatePassed == false`, `newRejectCount >= 1`, `ifcr > 0`, and non-empty `gateViolations`.
3. Invalid flags, missing/malformed JSONL input, or rule compile errors exit `2`.
