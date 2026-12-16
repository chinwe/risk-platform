package redis

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/spaceguard"
)

func TestSpaceGrantStoreLifecycleOverRESP(t *testing.T) {
	var kvMu sync.Mutex
	kv := make(map[string]string)

	srv := startMockRESPServer(t, "space-secret", 0)
	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		kvMu.Lock()
		defer kvMu.Unlock()
		switch script {
		case RedisSpaceGrantPutLua:
			if len(keys) < 2 || len(args) < 3 {
				return "-ERR bad args\r\n"
			}
			kv[keys[0]] = args[0]
			var ids []string
			if rawIdx, ok := kv[keys[1]]; ok && rawIdx != "" {
				_ = json.Unmarshal([]byte(rawIdx), &ids)
			}
			found := false
			for _, id := range ids {
				if id == args[1] {
					found = true
					break
				}
			}
			if !found {
				ids = append(ids, args[1])
			}
			b, _ := json.Marshal(ids)
			kv[keys[1]] = string(b)
			return ":1\r\n"
		case RedisSpaceGrantGetLua:
			val, ok := kv[keys[0]]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)
		case RedisSpaceGrantRevokeLua:
			raw, ok := kv[keys[0]]
			if !ok || raw == "" {
				return "$0\r\n\r\n"
			}
			var g spaceguard.InstallerGrant
			if err := json.Unmarshal([]byte(raw), &g); err != nil {
				return "$0\r\n\r\n"
			}
			nowSec, _ := strconv.ParseInt(args[0], 10, 64)
			if !g.Revoked {
				g.Revoked = true
				g.RevokedAt = nowSec
				b, _ := json.Marshal(g)
				kv[keys[0]] = string(b)
				return fmt.Sprintf("$%d\r\n%s\r\n", len(b), string(b))
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(raw), raw)
		case RedisSpaceGrantFindActiveLua:
			rawIdx, ok := kv[keys[0]]
			if !ok || rawIdx == "" {
				return "$2\r\n[]\r\n"
			}
			var ids []string
			if err := json.Unmarshal([]byte(rawIdx), &ids); err != nil {
				return "$2\r\n[]\r\n"
			}
			prefix := args[0]
			nowSec, _ := strconv.ParseInt(args[1], 10, 64)
			var out []spaceguard.InstallerGrant
			for _, gid := range ids {
				raw, exists := kv[prefix+gid]
				if !exists || raw == "" {
					continue
				}
				var g spaceguard.InstallerGrant
				if err := json.Unmarshal([]byte(raw), &g); err == nil {
					if !g.Revoked && g.ExpiresAt > nowSec {
						out = append(out, g)
					}
				}
			}
			if len(out) == 0 {
				return "$2\r\n[]\r\n"
			}
			b, _ := json.Marshal(out)
			return fmt.Sprintf("$%d\r\n%s\r\n", len(b), string(b))
		default:
			return "-ERR unexpected script\r\n"
		}
	}
	srv.mu.Unlock()
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "space-secret", 500*time.Millisecond)
	store := NewSpaceGrantStore(client)
	ctx := context.Background()

	grant := spaceguard.InstallerGrant{
		GrantID:          "grant_test123",
		CustomerTenantID: "t_cust",
		SpaceID:          "sp_1",
		GranteeSubjectID: "pro_op_1",
		GranteeTenantID:  "t_pro",
		Scopes:           []string{"live_view"},
		AllowedCameraSNs: []string{"cam_01"},
		CreatedAt:        1700000000,
		ExpiresAt:        1700007200,
	}
	if err := store.PutGrant(ctx, grant); err != nil {
		t.Fatalf("PutGrant failed: %v", err)
	}

	got, ok, err := store.GetGrant(ctx, "t_cust", "grant_test123")
	if err != nil || !ok || got.GrantID != "grant_test123" || got.SpaceID != "sp_1" {
		t.Fatalf("GetGrant failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	active, err := store.FindActiveGrants(ctx, "t_cust", "sp_1", "pro_op_1", 1700000100)
	if err != nil || len(active) != 1 || active[0].GrantID != "grant_test123" {
		t.Fatalf("FindActiveGrants failed: active=%+v err=%v", active, err)
	}

	revoked, err := store.RevokeGrant(ctx, "t_cust", "grant_test123", 1700000200)
	if err != nil || !revoked.Revoked || revoked.RevokedAt != 1700000200 {
		t.Fatalf("RevokeGrant failed: revoked=%+v err=%v", revoked, err)
	}

	activeAfter, err := store.FindActiveGrants(ctx, "t_cust", "sp_1", "pro_op_1", 1700000300)
	if err != nil || len(activeAfter) != 0 {
		t.Fatalf("expected 0 active grants after revoke, got %+v err=%v", activeAfter, err)
	}

	if _, err := store.RevokeGrant(ctx, "t_cust", "grant_missing", 1700000300); !errors.Is(err, spaceguard.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for missing grant revoke, got %v", err)
	}

	if !strings.HasPrefix(SpaceGrantKey("t_cust", "grant_test123"), "risk:space:grant:t_cust:grant_test123") {
		t.Fatalf("unexpected grant key: %s", SpaceGrantKey("t_cust", "grant_test123"))
	}
	if !strings.HasPrefix(SpaceGrantIndexKey("t_cust", "sp_1", "pro_op_1"), "risk:space:grant:idx:t_cust:sp_1:pro_op_1") {
		t.Fatalf("unexpected index key: %s", SpaceGrantIndexKey("t_cust", "sp_1", "pro_op_1"))
	}
}

func TestSpaceGrantStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewSpaceGrantStore(client)
	ctx := context.Background()

	if err := store.PutGrant(ctx, spaceguard.InstallerGrant{
		GrantID:          "g1",
		CustomerTenantID: "t_cust",
		SpaceID:          "sp_1",
		GranteeSubjectID: "op_1",
		Scopes:           []string{"live_view"},
	}); err == nil {
		t.Fatal("expected PutGrant error when Redis unreachable")
	}
	if _, _, err := store.GetGrant(ctx, "t_cust", "g1"); err == nil {
		t.Fatal("expected GetGrant error when Redis unreachable")
	}
	if _, err := store.RevokeGrant(ctx, "t_cust", "g1", 1700000000); err == nil {
		t.Fatal("expected RevokeGrant error when Redis unreachable")
	}
	if _, err := store.FindActiveGrants(ctx, "t_cust", "sp_1", "op_1", 1700000000); err == nil {
		t.Fatal("expected FindActiveGrants error when Redis unreachable")
	}
}
