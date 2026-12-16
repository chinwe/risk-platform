package redis

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chinwe/risk-platform/internal/devicefp"
)

func TestDeviceFPStoreLifecycleOverRESP(t *testing.T) {
	var kvMu sync.Mutex
	kv := make(map[string]string)

	srv := startMockRESPServer(t, "devfp-secret", 0)
	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		kvMu.Lock()
		defer kvMu.Unlock()
		switch script {
		case RedisDeviceFPUpsertLua:
			if len(keys) < 1 || len(args) < 2 {
				return "-ERR bad args\r\n"
			}
			kv[keys[0]] = args[0]
			for _, idxKey := range keys[1:] {
				kv[idxKey] = args[1]
			}
			return ":1\r\n"
		case RedisDeviceFPGetLua:
			val, ok := kv[keys[0]]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)
		case RedisDeviceFPFindCandidatesLua:
			prefix := args[0]
			seen := make(map[string]struct{})
			var out []devicefp.DeviceProfile
			for _, idxKey := range keys {
				devID, ok := kv[idxKey]
				if !ok || devID == "" {
					continue
				}
				if _, dup := seen[devID]; dup {
					continue
				}
				seen[devID] = struct{}{}
				if raw, exists := kv[prefix+devID]; exists && raw != "" {
					var p devicefp.DeviceProfile
					if err := json.Unmarshal([]byte(raw), &p); err == nil {
						out = append(out, p)
					}
				}
			}
			b, _ := json.Marshal(out)
			if len(out) == 0 {
				b = []byte("[]")
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(b), string(b))
		default:
			return "-ERR unexpected script\r\n"
		}
	}
	srv.mu.Unlock()
	defer srv.Close()

	client := NewRESPClient(srv.Addr(), "devfp-secret", 500*time.Millisecond)
	store := NewDeviceFPStore(client)
	ctx := context.Background()

	prof := devicefp.DeviceProfile{
		DeviceID:        "dev_abc123",
		TenantID:        "t_A",
		PopJKT:          "jkt-1",
		SMBIOSHash:      "smbios-1",
		DiskSNHash:      "disk-1",
		MachineGUIDHash: "mguid-1",
		LastCounter:     10,
		FirstSeen:       1700000000,
		LastSeen:        1700000000,
	}
	if err := store.UpsertProfile(ctx, prof); err != nil {
		t.Fatalf("UpsertProfile failed: %v", err)
	}

	got, ok, err := store.GetProfile(ctx, "t_A", "dev_abc123")
	if err != nil || !ok || got.DeviceID != "dev_abc123" || got.LastCounter != 10 {
		t.Fatalf("GetProfile failed: got=%+v ok=%v err=%v", got, ok, err)
	}

	cands, err := store.FindCandidates(ctx, "t_A", devicefp.FingerprintInput{
		PopJKT:     "jkt-1",
		DiskSNHash: "disk-new",
	})
	if err != nil || len(cands) != 1 || cands[0].DeviceID != "dev_abc123" {
		t.Fatalf("FindCandidates failed: cands=%+v err=%v", cands, err)
	}

	if _, ok, err := store.GetProfile(ctx, "t_A", "dev_missing"); err != nil || ok {
		t.Fatalf("expected miss for unknown device, got ok=%v err=%v", ok, err)
	}

	if !strings.HasPrefix(DeviceFPProfileKey("t_A", "dev_abc123"), "risk:devfp:prof:t_A:dev_abc123") {
		t.Fatalf("unexpected profile key: %s", DeviceFPProfileKey("t_A", "dev_abc123"))
	}
}

func TestDeviceFPStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewDeviceFPStore(client)
	ctx := context.Background()

	if err := store.UpsertProfile(ctx, devicefp.DeviceProfile{DeviceID: "dev_1", PopJKT: "jkt-1"}); err == nil {
		t.Fatal("expected UpsertProfile error when Redis unreachable")
	}
	if _, _, err := store.GetProfile(ctx, "t", "dev_1"); err == nil {
		t.Fatal("expected GetProfile error when Redis unreachable")
	}
	if _, err := store.FindCandidates(ctx, "t", devicefp.FingerprintInput{PopJKT: "jkt-1"}); err == nil {
		t.Fatal("expected FindCandidates error when Redis unreachable")
	}
}
