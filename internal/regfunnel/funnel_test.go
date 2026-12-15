package regfunnel

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestDualSlotOTPGraceWindow(t *testing.T) {
	now := int64(1700000000)
	mgr := NewManager(Config{
		Pepper:   "test-pepper",
		OTPTTL:   5 * time.Minute,
		GraceTTL: 60 * time.Second,
		NowFunc:  func() time.Time { return time.Unix(now, 0) },
	})
	ctx := context.Background()

	res1, err := mgr.IssueOTP(ctx, "t_A", ChannelEmail, "Alice@Example.com", "111111", "", "203.0.113.0/24", "dev_1")
	if err != nil {
		t.Fatalf("IssueOTP 1 failed: %v", err)
	}
	if res1.SendSessionToken == "" || !strings.HasPrefix(res1.SendSessionToken, "rss_") {
		t.Fatalf("expected rss_ session token, got %q", res1.SendSessionToken)
	}

	now += 30
	res2, err := mgr.IssueOTP(ctx, "t_A", ChannelEmail, "alice@example.com", "222222", res1.SendSessionToken, "203.0.113.0/24", "dev_1")
	if err != nil {
		t.Fatalf("IssueOTP 2 failed: %v", err)
	}
	if res2.PrevExpiresAt != now+60 {
		t.Fatalf("expected prevExpiresAt=%d, got %d", now+60, res2.PrevExpiresAt)
	}

	// Previous code still verifies within 60s grace window.
	now += 45
	ver, err := mgr.VerifyOTP(ctx, "t_A", ChannelEmail, "alice@example.com", "111111", "203.0.113.0/24", "dev_1")
	if err != nil {
		t.Fatalf("expected prev code to verify within grace window, got %v", err)
	}
	if !ver.Verified || !strings.HasPrefix(ver.RegStageToken, "rst_") {
		t.Fatalf("expected verified email OTP with rst_ stage token, got %+v", ver)
	}

	// Consumed OTP cannot be replayed with either code.
	if _, err := mgr.VerifyOTP(ctx, "t_A", ChannelEmail, "alice@example.com", "222222", "203.0.113.0/24", "dev_1"); !errors.Is(err, ErrOTPNotFoundOrExpired) {
		t.Fatalf("expected ErrOTPNotFoundOrExpired after consumption, got %v", err)
	}
}

func TestOTPBurnOnFiveWrongAttempts(t *testing.T) {
	now := int64(1700001000)
	mgr := NewManager(Config{
		Pepper:      "test-pepper",
		MaxAttempts: 5,
		NowFunc:     func() time.Time { return time.Unix(now, 0) },
	})
	ctx := context.Background()

	if _, err := mgr.IssueOTP(ctx, "t_A", ChannelSMS, "+14155550101", "987654", "", "203.0.113.0/24", "dev_1"); err != nil {
		t.Fatalf("IssueOTP failed: %v", err)
	}

	for i := 1; i <= 4; i++ {
		if _, err := mgr.VerifyOTP(ctx, "t_A", ChannelSMS, "+14155550101", "000000", "203.0.113.0/24", "dev_1"); !errors.Is(err, ErrOTPInvalid) {
			t.Fatalf("attempt %d: expected ErrOTPInvalid, got %v", i, err)
		}
	}

	// 5th wrong attempt burns the OTP.
	if _, err := mgr.VerifyOTP(ctx, "t_A", ChannelSMS, "+14155550101", "000000", "203.0.113.0/24", "dev_1"); !errors.Is(err, ErrOTPBurned) {
		t.Fatalf("attempt 5: expected ErrOTPBurned, got %v", err)
	}

	// 6th attempt with the real code must fail because the OTP was burned.
	if _, err := mgr.VerifyOTP(ctx, "t_A", ChannelSMS, "+14155550101", "987654", "203.0.113.0/24", "dev_1"); !errors.Is(err, ErrOTPNotFoundOrExpired) {
		t.Fatalf("attempt 6 with valid code: expected ErrOTPNotFoundOrExpired, got %v", err)
	}
}

func TestStageTokenBindingAndSingleUseConsume(t *testing.T) {
	now := int64(1700002000)
	mgr := NewManager(Config{
		Pepper:   "test-pepper",
		StageTTL: 10 * time.Minute,
		NowFunc:  func() time.Time { return time.Unix(now, 0) },
	})
	ctx := context.Background()

	if _, err := mgr.IssueOTP(ctx, "t_A", ChannelEmail, "bob@example.com", "333333", "", "198.51.100.0/24", "dev_bob"); err != nil {
		t.Fatalf("IssueOTP failed: %v", err)
	}
	ver, err := mgr.VerifyOTP(ctx, "t_A", ChannelEmail, "bob@example.com", "333333", "198.51.100.0/24", "dev_bob")
	if err != nil || ver.RegStageToken == "" {
		t.Fatalf("VerifyOTP failed: ver=%+v err=%v", ver, err)
	}

	// Valid on matching ip24 and deviceId (non-consuming).
	ok, err := mgr.ValidateStageToken(ctx, "t_A", ver.RegStageToken, "198.51.100.0/24", "dev_bob", false)
	if err != nil || !ok {
		t.Fatalf("expected valid stage token, got ok=%v err=%v", ok, err)
	}

	// Rejected on ip24 drift.
	ok, err = mgr.ValidateStageToken(ctx, "t_A", ver.RegStageToken, "203.0.113.0/24", "dev_bob", false)
	if err != nil || ok {
		t.Fatalf("expected stage token rejected on ip24 drift, got ok=%v err=%v", ok, err)
	}

	// Rejected on deviceId drift.
	ok, err = mgr.ValidateStageToken(ctx, "t_A", ver.RegStageToken, "198.51.100.0/24", "dev_other", false)
	if err != nil || ok {
		t.Fatalf("expected stage token rejected on deviceId drift, got ok=%v err=%v", ok, err)
	}

	// Single-use consume succeeds once, then fails.
	ok, err = mgr.ValidateStageToken(ctx, "t_A", ver.RegStageToken, "198.51.100.0/24", "dev_bob", true)
	if err != nil || !ok {
		t.Fatalf("expected first consume to succeed, got ok=%v err=%v", ok, err)
	}
	ok, err = mgr.ValidateStageToken(ctx, "t_A", ver.RegStageToken, "198.51.100.0/24", "dev_bob", true)
	if err != nil || ok {
		t.Fatalf("expected second consume to fail, got ok=%v err=%v", ok, err)
	}
}

func TestDynamicCaptchaExemptionRules(t *testing.T) {
	now := int64(1700003000)
	mgr := NewManager(Config{
		Pepper:  "test-pepper",
		NowFunc: func() time.Time { return time.Unix(now, 0) },
	})
	ctx := context.Background()

	// 1. First send (no session token) -> captcha forced.
	a0, err := mgr.EvaluateSendCaptcha(ctx, "t_A", "", "carol@example.com", "203.0.113.0/24", "dev_c")
	if err != nil || !a0.CaptchaRequired || a0.SendCount != 0 {
		t.Fatalf("first send should force captcha: %+v err=%v", a0, err)
	}

	// Issue 1st email OTP -> sendCount=1, cooldown=30s.
	iss1, err := mgr.IssueOTP(ctx, "t_A", ChannelEmail, "carol@example.com", "123456", "", "203.0.113.0/24", "dev_c")
	if err != nil {
		t.Fatalf("IssueOTP 1 failed: %v", err)
	}
	if iss1.Captcha == nil || iss1.Captcha.CooldownSec != 30 {
		t.Fatalf("expected cooldown 30s on send 1, got %+v", iss1.Captcha)
	}

	// 2. First resend with same email & same env -> exempt!
	a1, err := mgr.EvaluateSendCaptcha(ctx, "t_A", iss1.SendSessionToken, "CAROL@example.com", "203.0.113.0/24", "dev_c")
	if err != nil || a1.CaptchaRequired || a1.SendCount != 1 || a1.EnvDrifted || a1.EmailChanged {
		t.Fatalf("first resend same email/env should be exempt: %+v err=%v", a1, err)
	}

	// 3. Email change -> captcha forced.
	aEmail, err := mgr.EvaluateSendCaptcha(ctx, "t_A", iss1.SendSessionToken, "dave@example.com", "203.0.113.0/24", "dev_c")
	if err != nil || !aEmail.CaptchaRequired || !aEmail.EmailChanged {
		t.Fatalf("email change should force captcha: %+v err=%v", aEmail, err)
	}

	// 4. Env drift (IP or device) -> captcha forced.
	aIP, err := mgr.EvaluateSendCaptcha(ctx, "t_A", iss1.SendSessionToken, "carol@example.com", "198.51.100.0/24", "dev_c")
	if err != nil || !aIP.CaptchaRequired || !aIP.EnvDrifted {
		t.Fatalf("ip drift should force captcha: %+v err=%v", aIP, err)
	}
	aDev, err := mgr.EvaluateSendCaptcha(ctx, "t_A", iss1.SendSessionToken, "carol@example.com", "203.0.113.0/24", "dev_other")
	if err != nil || !aDev.CaptchaRequired || !aDev.EnvDrifted {
		t.Fatalf("device drift should force captcha: %+v err=%v", aDev, err)
	}

	// 5. Second resend (sendCount=2) -> captcha forced again, cooldown=60s.
	now += 35
	iss2, err := mgr.IssueOTP(ctx, "t_A", ChannelEmail, "carol@example.com", "654321", iss1.SendSessionToken, "203.0.113.0/24", "dev_c")
	if err != nil {
		t.Fatalf("IssueOTP 2 failed: %v", err)
	}
	if iss2.Captcha == nil || iss2.Captcha.CooldownSec != 60 {
		t.Fatalf("expected cooldown 60s on send 2, got %+v", iss2.Captcha)
	}
	a2, err := mgr.EvaluateSendCaptcha(ctx, "t_A", iss1.SendSessionToken, "carol@example.com", "203.0.113.0/24", "dev_c")
	if err != nil || !a2.CaptchaRequired || a2.SendCount != 2 {
		t.Fatalf("second resend should force captcha: %+v err=%v", a2, err)
	}

	metrics := mgr.PrometheusMetrics()
	for _, needle := range []string{
		`risk_regfunnel_ops_total{op="otp_issued"} 2`,
		`risk_regfunnel_ops_total{op="captcha_exempt"} 1`,
		`risk_regfunnel_ops_total{op="captcha_required"} 5`,
	} {
		if !strings.Contains(metrics, needle) {
			t.Fatalf("expected %q in metrics:\n%s", needle, metrics)
		}
	}
}
