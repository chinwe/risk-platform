# Feature: AI Agent OBO Delegation Governance & HITL Step-Up Approval

## Scope
- `internal/agentgov`: pure-kernel OBO delegation chain validator (`ValidateDelegationChain`, strict monotonic scope attenuation, max depth, hop expiry, required scope) and HITL approval ticket `Governor` (`RequestApproval`, `Approve`, `Deny`, `GetApproval`, `AssessToolCall`, self-approval guard, `MemoryApprovalStore`).
- `internal/adapter/redis/agent_approval.go`: atomic Lua `AgentApprovalStore` (`risk:agent:hitl:{tenant}:{approvalID}`, `risk:agent:hitl:idx:{tenant}:{subject}:{tool}:{argsHash}`).
- `configs/rules/R-13.yaml` & `configs/rules/R-08.yaml`: `R-13` (`AGENT_DELEGATION_VIOLATION`, `REJECT`) and `R-08` (`not agent_hitl_approved` bypass).
- `internal/service/window_provider.go` & `internal/adapter/redis/provider.go`: per-request OBO/HITL assessment (`agent_delegation_depth`, `agent_scope_escalated`, `agent_hitl_approved`) without stale L1 OBO caching.
- `internal/server/http.go` & `cmd/risk-service/main.go`: `POST /v1/agent/approvals`, `POST /v1/agent/approvals/{approve,deny}`, `GET /v1/agent/approvals/{id}`, `-agent-max-delegation-depth`, `-agent-hitl-ttl`.

## Verification Criteria
1. `agent.tool_call` with scope-escalated OBO chain (`["read:cam"]` -> `["read:cam","delete:nvr"]`) triggers `R-13` (`REJECT`, `CREDENTIAL_RISK`).
2. `agent.tool_call` with 4-hop OBO chain (`depth=4 > 3`) triggers `R-13` (`REJECT`, `CREDENTIAL_RISK`).
3. `agent.tool_call` with valid attenuated OBO chain and `agent_sensitive_tool=true, dpop_bound=false` triggers `R-08` (`CHALLENGE`, `DEVICE_RISK`).
4. `POST /v1/agent/approvals` creates a `PENDING` ticket (`201`) retrievable via `GET /v1/agent/approvals/{id}`.
5. `POST /v1/agent/approvals/approve` rejects self-approval (`approverId == subjectId`) with `403`, and accepts a distinct human approver (`200`, `APPROVED`).
6. Re-evaluating the same `agent.tool_call` (`toolName`, `argsHash`) resolves `agent_hitl_approved=true` and flips `R-08` to `PASS`.
7. `/metrics` exposes `risk_agent_gov_total{op="chain_ok|chain_escalated|chain_depth_exceeded|hitl_requested|hitl_approved|hitl_denied|hitl_matched"}`.
