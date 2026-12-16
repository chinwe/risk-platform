package devicefp

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestScoreSimilarity(t *testing.T) {
	base := FingerprintInput{
		PopJKT:          "jkt-1",
		SMBIOSHash:      "smbios-1",
		DiskSNHash:      "disk-1",
		MachineGUIDHash: "mguid-1",
	}
	sim, hw := ScoreSimilarity(base, base)
	if sim != 1.0 || hw != 0 {
		t.Fatalf("expected 1.0/0 for identical, got %v/%d", sim, hw)
	}

	diskSwap := base
	diskSwap.DiskSNHash = "disk-2"
	sim, hw = ScoreSimilarity(base, diskSwap)
	if sim < 0.84 || sim > 0.86 || hw != 1 {
		t.Fatalf("expected ~0.85/1 for single disk swap, got %v/%d", sim, hw)
	}

	fork := base
	fork.SMBIOSHash = "smbios-2"
	fork.DiskSNHash = "disk-2"
	fork.MachineGUIDHash = "mguid-2"
	sim, hw = ScoreSimilarity(base, fork)
	if sim != 0.5 || hw != 3 {
		t.Fatalf("expected 0.5/3 for 3-anchor fork with same PoP, got %v/%d", sim, hw)
	}
}

func TestManagerFuzzyMergeAndCloneDetection(t *testing.T) {
	now := time.Unix(1700000000, 0)
	mgr := NewManager(Config{
		Store:          NewMemoryStore(),
		MergeThreshold: 0.70,
		ForkWindow:     30 * time.Minute,
		CloneTTL:       30 * time.Minute,
		NowFunc:        func() time.Time { return now },
	})
	ctx := context.Background()

	// Fresh device creation.
	baseIn := FingerprintInput{
		TenantID:         "t_A",
		PopJKT:           "jkt-pc-1",
		SMBIOSHash:       "smbios-1",
		DiskSNHash:       "disk-1",
		MachineGUIDHash:  "mguid-1",
		MonotonicCounter: 10,
	}
	res1, err := mgr.IngestAndResolve(ctx, baseIn)
	if err != nil {
		t.Fatalf("IngestAndResolve baseline failed: %v", err)
	}
	if res1.Matched || res1.Merged || res1.CloneSuspected || !strings.HasPrefix(res1.DeviceID, "dev_") {
		t.Fatalf("unexpected baseline result: %+v", res1)
	}

	// Benign single-disk replacement merges into the same deviceId.
	now = now.Add(2 * time.Minute)
	diskSwapIn := baseIn
	diskSwapIn.DiskSNHash = "disk-2"
	diskSwapIn.MonotonicCounter = 11
	res2, err := mgr.IngestAndResolve(ctx, diskSwapIn)
	if err != nil {
		t.Fatalf("IngestAndResolve disk swap failed: %v", err)
	}
	if res2.DeviceID != res1.DeviceID || !res2.Matched || !res2.Merged || res2.CloneSuspected || res2.HardwareSlotsChanged != 1 || res2.Similarity < 0.70 {
		t.Fatalf("expected benign fuzzy merge, got %+v", res2)
	}

	// Assess after benign merge returns clean.
	clone, sim, resolvedID, err := mgr.Assess(ctx, "t_A", res1.DeviceID, nil)
	if err != nil || clone || sim != 1.0 || resolvedID != res1.DeviceID {
		t.Fatalf("expected clean Assess after merge, got clone=%v sim=%v id=%s err=%v", clone, sim, resolvedID, err)
	}

	// Monotonic counter rollback triggers counter_rollback clone flag.
	now = now.Add(1 * time.Minute)
	rollbackIn := diskSwapIn
	rollbackIn.MonotonicCounter = 5
	res3, err := mgr.IngestAndResolve(ctx, rollbackIn)
	if err != nil {
		t.Fatalf("IngestAndResolve rollback failed: %v", err)
	}
	if !res3.CloneSuspected || res3.CloneReason != "counter_rollback" || res3.DeviceID != res1.DeviceID {
		t.Fatalf("expected counter_rollback clone detection, got %+v", res3)
	}

	// Assess preserves active CloneFlagged until CloneFlaggedUntil.
	clone, _, _, err = mgr.Assess(ctx, "t_A", res1.DeviceID, nil)
	if err != nil || !clone {
		t.Fatalf("expected Assess to report active clone flag, got clone=%v err=%v", clone, err)
	}

	// Hardware fork on a fresh device (2+ core anchors changed within ForkWindow).
	forkBase := FingerprintInput{
		TenantID:         "t_A",
		PopJKT:           "jkt-pc-2",
		SMBIOSHash:       "smbios-a",
		DiskSNHash:       "disk-a",
		MachineGUIDHash:  "mguid-a",
		MonotonicCounter: 1,
	}
	res4, err := mgr.IngestAndResolve(ctx, forkBase)
	if err != nil {
		t.Fatalf("IngestAndResolve forkBase failed: %v", err)
	}

	now = now.Add(5 * time.Minute)
	forked := FingerprintInput{
		TenantID:         "t_A",
		PopJKT:           "jkt-pc-2",
		SMBIOSHash:       "smbios-b",
		DiskSNHash:       "disk-b",
		MachineGUIDHash:  "mguid-b",
		MonotonicCounter: 2,
	}
	res5, err := mgr.IngestAndResolve(ctx, forked)
	if err != nil {
		t.Fatalf("IngestAndResolve forked failed: %v", err)
	}
	if !res5.CloneSuspected || res5.CloneReason != "hardware_fork" || res5.DeviceID != res4.DeviceID || res5.HardwareSlotsChanged < 2 {
		t.Fatalf("expected hardware_fork clone detection, got %+v", res5)
	}

	metrics := mgr.PrometheusMetrics()
	if !strings.Contains(metrics, `risk_devicefp_ops_total{op="clone_counter_rollback"} 1`) ||
		!strings.Contains(metrics, `risk_devicefp_ops_total{op="clone_hardware_fork"} 1`) ||
		!strings.Contains(metrics, `risk_devicefp_ops_total{op="merged"} 1`) {
		t.Fatalf("unexpected prometheus metrics:\n%s", metrics)
	}
}
