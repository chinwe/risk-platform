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

	"github.com/chinwe/risk-platform/internal/regfunnel"
)

func TestRegFunnelStoreLifecycleOverRESP(t *testing.T) {
	var kvMu sync.Mutex
	kv := make(map[string]string)

	srv := startMockRESPServer(t, "reg-secret", 0)
	srv.mu.Lock()
	srv.evalRESP = func(script string, keys, args []string) string {
		kvMu.Lock()
		defer kvMu.Unlock()
		key := ""
		if len(keys) > 0 {
			key = keys[0]
		}
		switch script {
		case RedisRegOTPUpsertLua:
			var obj regfunnel.OTPRecord
			if err := json.Unmarshal([]byte(args[0]), &obj); err != nil {
				return "-ERR bad json\r\n"
			}
			graceTTL, _ := strconv.ParseInt(args[1], 10, 64)
			nowSec, _ := strconv.ParseInt(args[2], 10, 64)
			if existing, ok := kv[key]; ok && existing != "" {
				var prev regfunnel.OTPRecord
				if err := json.Unmarshal([]byte(existing), &prev); err == nil {
					if prev.ExpiresAt > nowSec && prev.CurrHash != "" {
						shiftedExp := nowSec + graceTTL
						if prev.ExpiresAt < shiftedExp {
							shiftedExp = prev.ExpiresAt
						}
						if shiftedExp > nowSec {
							obj.PrevHash = prev.CurrHash
							obj.PrevExpiresAt = shiftedExp
						}
					}
				}
			}
			obj.Attempts = 0
			updated, _ := json.Marshal(obj)
			kv[key] = string(updated)
			return fmt.Sprintf("$%d\r\n%s\r\n", len(updated), updated)

		case RedisRegOTPVerifyConsumeLua:
			existing, ok := kv[key]
			if !ok || existing == "" {
				return "$9\r\nNOT_FOUND\r\n"
			}
			var obj regfunnel.OTPRecord
			if err := json.Unmarshal([]byte(existing), &obj); err != nil {
				return "-ERR bad json\r\n"
			}
			codeHash := args[0]
			nowSec, _ := strconv.ParseInt(args[1], 10, 64)
			currValid := obj.CurrHash != "" && obj.ExpiresAt > nowSec
			prevValid := obj.PrevHash != "" && obj.PrevExpiresAt > nowSec
			if !currValid && !prevValid {
				delete(kv, key)
				return "$9\r\nNOT_FOUND\r\n"
			}
			if (currValid && obj.CurrHash == codeHash) || (prevValid && obj.PrevHash == codeHash) {
				delete(kv, key)
				reply := fmt.Sprintf("MATCHED:%d", obj.Attempts)
				return fmt.Sprintf("$%d\r\n%s\r\n", len(reply), reply)
			}
			obj.Attempts++
			maxAttempts := obj.MaxAttempts
			if maxAttempts < 1 {
				maxAttempts = 5
			}
			if obj.Attempts >= maxAttempts {
				delete(kv, key)
				reply := fmt.Sprintf("BURNED:%d", obj.Attempts)
				return fmt.Sprintf("$%d\r\n%s\r\n", len(reply), reply)
			}
			updated, _ := json.Marshal(obj)
			kv[key] = string(updated)
			reply := fmt.Sprintf("INVALID:%d", obj.Attempts)
			return fmt.Sprintf("$%d\r\n%s\r\n", len(reply), reply)

		case RedisRegKVPutLua:
			kv[key] = args[0]
			return ":1\r\n"

		case RedisRegKVGetLua:
			val, ok := kv[key]
			if !ok {
				return "$0\r\n\r\n"
			}
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)

		case RedisRegKVConsumeLua:
			val, ok := kv[key]
			if !ok {
				return "$0\r\n\r\n"
			}
			delete(kv, key)
			return fmt.Sprintf("$%d\r\n%s\r\n", len(val), val)

		default:
			return "-ERR unexpected script\r\n"
		}
	}
	srv.mu.Unlock()
	defer srv.Close()

	now := int64(1700000000)
	client := NewRESPClient(srv.Addr(), "reg-secret", 500*time.Millisecond)
	store := NewRegFunnelStore(client)
	store.nowFunc = func() time.Time { return time.Unix(now, 0) }
	ctx := context.Background()

	// Dual-slot UpsertOTP + VerifyAndConsumeOTP on prev slot.
	rec1, err := store.UpsertOTP(ctx, regfunnel.OTPRecord{
		TenantID:    "t_A",
		Channel:     regfunnel.ChannelEmail,
		TargetHash:  "th_1",
		CurrHash:    "ch_1",
		MaxAttempts: 5,
		ExpiresAt:   now + 300,
	}, 60, now)
	if err != nil || rec1.PrevHash != "" {
		t.Fatalf("UpsertOTP 1 failed: rec=%+v err=%v", rec1, err)
	}

	now += 20
	rec2, err := store.UpsertOTP(ctx, regfunnel.OTPRecord{
		TenantID:    "t_A",
		Channel:     regfunnel.ChannelEmail,
		TargetHash:  "th_1",
		CurrHash:    "ch_2",
		MaxAttempts: 5,
		ExpiresAt:   now + 300,
	}, 60, now)
	if err != nil || rec2.PrevHash != "ch_1" || rec2.PrevExpiresAt != now+60 {
		t.Fatalf("UpsertOTP 2 dual-slot shift failed: rec=%+v err=%v", rec2, err)
	}

	matched, burned, _, err := store.VerifyAndConsumeOTP(ctx, "t_A", regfunnel.ChannelEmail, "th_1", "ch_1", now+10)
	if err != nil || !matched || burned {
		t.Fatalf("VerifyAndConsumeOTP prev slot failed: matched=%v burned=%v err=%v", matched, burned, err)
	}

	// Burn on 5 wrong attempts.
	if _, err := store.UpsertOTP(ctx, regfunnel.OTPRecord{
		TenantID:    "t_A",
		Channel:     regfunnel.ChannelSMS,
		TargetHash:  "th_2",
		CurrHash:    "ch_good",
		MaxAttempts: 5,
		ExpiresAt:   now + 300,
	}, 60, now); err != nil {
		t.Fatalf("UpsertOTP SMS failed: %v", err)
	}
	for i := 1; i <= 4; i++ {
		m, b, att, err := store.VerifyAndConsumeOTP(ctx, "t_A", regfunnel.ChannelSMS, "th_2", "ch_bad", now+10)
		if err != nil || m || b || att != i {
			t.Fatalf("attempt %d: expected invalid attempt=%d, got m=%v b=%v att=%d err=%v", i, i, m, b, att, err)
		}
	}
	m, b, att, err := store.VerifyAndConsumeOTP(ctx, "t_A", regfunnel.ChannelSMS, "th_2", "ch_bad", now+10)
	if err != nil || m || !b || att != 5 {
		t.Fatalf("attempt 5: expected burned=true attempts=5, got m=%v b=%v att=%d err=%v", m, b, att, err)
	}
	if _, _, _, err := store.VerifyAndConsumeOTP(ctx, "t_A", regfunnel.ChannelSMS, "th_2", "ch_good", now+10); !errors.Is(err, regfunnel.ErrOTPNotFoundOrExpired) {
		t.Fatalf("expected ErrOTPNotFoundOrExpired after burn, got %v", err)
	}

	// StageToken put, get, consume.
	st := regfunnel.StageToken{
		Token:     "rst_abc123",
		TenantID:  "t_A",
		EmailHash: "th_1",
		IP24:      "203.0.113.0/24",
		DeviceID:  "dev_1",
		IssuedAt:  now,
		ExpiresAt: now + 600,
	}
	if err := store.PutStageToken(ctx, st); err != nil {
		t.Fatalf("PutStageToken failed: %v", err)
	}
	gotSt, ok, err := store.GetStageToken(ctx, "t_A", st.Token, now+10)
	if err != nil || !ok || gotSt.EmailHash != "th_1" {
		t.Fatalf("GetStageToken failed: got=%+v ok=%v err=%v", gotSt, ok, err)
	}
	consSt, ok, err := store.ConsumeStageToken(ctx, "t_A", st.Token, now+10)
	if err != nil || !ok || consSt.Token != st.Token {
		t.Fatalf("ConsumeStageToken failed: got=%+v ok=%v err=%v", consSt, ok, err)
	}
	if _, ok, err := store.GetStageToken(ctx, "t_A", st.Token, now+10); err != nil || ok {
		t.Fatalf("expected stage token gone after consume, got ok=%v err=%v", ok, err)
	}

	// SendSession put, get, expiry.
	ss := regfunnel.SendSession{
		Token:         "rss_xyz789",
		TenantID:      "t_A",
		EmailHash:     "th_1",
		IP24:          "203.0.113.0/24",
		DeviceID:      "dev_1",
		SendCount:     1,
		CooldownUntil: now + 30,
		ExpiresAt:     now + 900,
	}
	if err := store.PutSendSession(ctx, ss); err != nil {
		t.Fatalf("PutSendSession failed: %v", err)
	}
	gotSS, ok, err := store.GetSendSession(ctx, "t_A", ss.Token, now+10)
	if err != nil || !ok || gotSS.SendCount != 1 {
		t.Fatalf("GetSendSession failed: got=%+v ok=%v err=%v", gotSS, ok, err)
	}
	if _, ok, err := store.GetSendSession(ctx, "t_A", ss.Token, now+1000); err != nil || ok {
		t.Fatalf("expected expired SendSession miss, got ok=%v err=%v", ok, err)
	}
}

func TestRegFunnelStoreUnreachableError(t *testing.T) {
	srv := startMockRESPServer(t, "", 0)
	addr := srv.Addr()
	srv.Close()

	client := NewRESPClient(addr, "", 100*time.Millisecond)
	store := NewRegFunnelStore(client)
	ctx := context.Background()
	now := time.Now().Unix()

	if _, err := store.UpsertOTP(ctx, regfunnel.OTPRecord{Channel: "email", TargetHash: "th", CurrHash: "ch", ExpiresAt: now + 60}, 60, now); err == nil {
		t.Fatal("expected UpsertOTP error when Redis unreachable")
	}
	if _, _, _, err := store.VerifyAndConsumeOTP(ctx, "t", "email", "th", "ch", now); err == nil {
		t.Fatal("expected VerifyAndConsumeOTP error when Redis unreachable")
	}
	if err := store.PutStageToken(ctx, regfunnel.StageToken{Token: "rst_1", EmailHash: "th", ExpiresAt: now + 60}); err == nil {
		t.Fatal("expected PutStageToken error when Redis unreachable")
	}
	if _, _, err := store.GetStageToken(ctx, "t", "rst_1", now); err == nil {
		t.Fatal("expected GetStageToken error when Redis unreachable")
	}
	if _, _, err := store.ConsumeStageToken(ctx, "t", "rst_1", now); err == nil {
		t.Fatal("expected ConsumeStageToken error when Redis unreachable")
	}
	if err := store.PutSendSession(ctx, regfunnel.SendSession{Token: "rss_1", EmailHash: "th", ExpiresAt: now + 60}); err == nil {
		t.Fatal("expected PutSendSession error when Redis unreachable")
	}
	if _, _, err := store.GetSendSession(ctx, "t", "rss_1", now); err == nil {
		t.Fatal("expected GetSendSession error when Redis unreachable")
	}
}
