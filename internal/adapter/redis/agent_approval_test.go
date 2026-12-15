package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/agentgov"
)

func TestAgentApprovalStoreLifecycleOverRESP(t *testing.T) {
	var kvMu sync.Mutex
	kv := make(map[string]string)

	srv := startMockRESPServer(t, "hitl-secret", 0)
	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		kvMu.Lock()
		defer kvMu.Unlock()
		key := ""
		if len(keys) > 0 {
			key = keys[0]
		}
		switch script {
		case RedisAgentHITLPutLua:
			kv[key] = args[0]
			if len(args) >= 4 && args[2] != "" && args[3] != "" {
				kv[args[2]] = args[3]
			}
			return ":1\r\n"
		case RedisAgentHITLGetLua:
			val, ok := kv[key]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)
		case RedisAgentHITLTransitionLua:
			raw, ok := kv[key]
			if !ok {
				return "$9\r\nNOT_FOUND\r\n"
			}
			var a agentgov.Approval
			if err := json.Unmarshal([]byte(raw), &a); err != nil {
				return "-ERR bad json\r\n"
			}
			if a.Status != agentgov.StatusPending {
				return "$18\r\nINVALID_TRANSITION\r\n"
			}
			nowSec, _ := strconv.ParseInt(args[3], 10, 64)
			if a.ExpiresAt <= nowSec {
				return "$7\r\nEXPIRED\r\n"
			}
			a.Status = agentgov.ApprovalStatus(args[0])
			a.ApproverID = args[1]
			a.DecidedAt = nowSec
			if args[2] != "" {
				a.Reason = args[2]
			}
			updated, _ := json.Marshal(a)
			kv[key] = string(updated)
			if a.Status == agentgov.StatusApproved {
				idxKey := args[4] + a.TenantID + ":" + a.SubjectID + ":" + a.ToolName + ":" + a.ArgsHash
				kv[idxKey] = a.ApprovalID
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(updated), updated)
		case RedisAgentHITLFindApprovedLua:
			id, ok := kv[key]
			if !ok || id == "" {
				return "$0\r\n\r\n"
			}
			rec, ok := kv[args[0]+id]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(rec), rec)
		default:
			return "-ERR unexpected script\r\n"
		}
	}
	srv.mu.Unlock()
	defer srv.Close()

	now := int64(1700000000)
	client := NewRESPClient(srv.Addr(), "hitl-secret", 500*time.Millisecond)
	store := NewAgentApprovalStore(client)
	store.nowFunc = func() time.Time { return time.Unix(now, 0) }
	ctx := context.Background()

	ticket := agentgov.Approval{
		ApprovalID: "hitl_0123456789abcdef",
		TenantID:   "t_A",
		SubjectID:  "agent_u1",
		ToolName:   "delete_nvr_footage",
		ArgsHash:   "sha256:111",
		Reason:     "cleanup",
		Status:     agentgov.StatusPending,
		CreatedAt:  now,
		ExpiresAt:  now + 300,
	}
	if err := store.PutApproval(ctx, ticket); err != nil {
		t.Fatalf("PutApproval failed: %v", err)
	}

	got, ok, err := store.GetApproval(ctx, "t_A", ticket.ApprovalID)
	if err != nil || !ok || got.Status != agentgov.StatusPending {
		t.Fatalf("GetApproval failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	// Not approved yet.
	if _, ok, err := store.FindApproved(ctx, "t_A", "agent_u1", "delete_nvr_footage", "sha256:111", now+10); err != nil || ok {
		t.Fatalf("expected FindApproved miss before approval, got ok=%v err=%v", ok, err)
	}

	// Approve atomically.
	approved, err := store.TransitionApproval(ctx, "t_A", ticket.ApprovalID, agentgov.StatusApproved, "sec_ops_1", "", now+20)
	if err != nil || approved.Status != agentgov.StatusApproved || approved.ApproverID != "sec_ops_1" {
		t.Fatalf("TransitionApproval failed: approved=%+v err=%v", approved, err)
	}

	// Double transition rejected.
	if _, err := store.TransitionApproval(ctx, "t_A", ticket.ApprovalID, agentgov.StatusDenied, "sec_ops_2", "late", now+25); !errors.Is(err, agentgov.ErrInvalidTransition) {
		t.Fatalf("expected ErrInvalidTransition, got %v", err)
	}

	// FindApproved hits within TTL and misses after expiry.
	found, ok, err := store.FindApproved(ctx, "t_A", "agent_u1", "delete_nvr_footage", "sha256:111", now+30)
	if err != nil || !ok || found.ApprovalID != ticket.ApprovalID {
		t.Fatalf("FindApproved failed: found=%+v ok=%v err=%v", found, ok, err)
	}
	if _, ok, err := store.FindApproved(ctx, "t_A", "agent_u1", "delete_nvr_footage", "sha256:111", now+400); err != nil || ok {
		t.Fatalf("expected FindApproved miss after expiry, got ok=%v err=%v", ok, err)
	}

	// Expired pending ticket transition fails with ErrExpired.
	expTicket := agentgov.Approval{
		ApprovalID: "hitl_fedcba9876543210",
		TenantID:   "t_A",
		SubjectID:  "agent_u2",
		ToolName:   "export_all",
		ArgsHash:   "sha256:222",
		Status:     agentgov.StatusPending,
		CreatedAt:  now,
		ExpiresAt:  now + 10,
	}
	if err := store.PutApproval(ctx, expTicket); err != nil {
		t.Fatalf("PutApproval expired failed: %v", err)
	}
	if _, err := store.TransitionApproval(ctx, "t_A", expTicket.ApprovalID, agentgov.StatusApproved, "sec_ops_1", "", now+20); !errors.Is(err, agentgov.ErrExpired) {
		t.Fatalf("expected ErrExpired, got %v", err)
	}

	// Missing ticket returns ErrNotFound.
	if _, err := store.TransitionApproval(ctx, "t_A", "hitl_missing", agentgov.StatusApproved, "sec_ops_1", "", now+20); !errors.Is(err, agentgov.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestAgentApprovalStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewAgentApprovalStore(client)
	ctx := context.Background()

	if err := store.PutApproval(ctx, agentgov.Approval{ApprovalID: "hitl_1", SubjectID: "u1", ToolName: "t1", ExpiresAt: time.Now().Unix() + 60}); err == nil {
		t.Fatal("expected PutApproval error when Redis unreachable")
	}
	if _, _, err := store.GetApproval(ctx, "t", "hitl_1"); err == nil {
		t.Fatal("expected GetApproval error when Redis unreachable")
	}
	if _, err := store.TransitionApproval(ctx, "t", "hitl_1", agentgov.StatusApproved, "op1", "", time.Now().Unix()); err == nil {
		t.Fatal("expected TransitionApproval error when Redis unreachable")
	}
	if _, _, err := store.FindApproved(ctx, "t", "u1", "t1", "h1", time.Now().Unix()); err == nil {
		t.Fatal("expected FindApproved error when Redis unreachable")
	}
}
