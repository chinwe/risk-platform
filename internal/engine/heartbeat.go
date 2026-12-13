package engine

import (
	"fmt"
	"sync"
)

type HeartbeatAlert struct {
	RuleID    string
	Expected  int64
	Actual    int64
	Ratio     float64
	WindowEnd int64
}

func (a HeartbeatAlert) Describe() string {
	return fmt.Sprintf("规则 %s 命中数异常：期望 %d，实际 %d（%.0f%%），窗口结束 %d",
		a.RuleID, a.Expected, a.Actual, a.Ratio*100, a.WindowEnd)
}

// RuleHeartbeat monitors silent rule failures (e.g. broken feature pipeline or bad reload).
type RuleHeartbeat struct {
	mu          sync.Mutex
	windowMs    int64
	floorRatio  float64
	expected    map[string]int64
	counts      map[string]int64
	windowStart int64
}

func NewRuleHeartbeat(windowMs int64, floorRatio float64, now int64) *RuleHeartbeat {
	return &RuleHeartbeat{
		windowMs:    windowMs,
		floorRatio:  floorRatio,
		expected:    make(map[string]int64),
		counts:      make(map[string]int64),
		windowStart: now,
	}
}

func (h *RuleHeartbeat) Register(ruleID string, expectedPerWindow int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.expected[ruleID] = expectedPerWindow
}

func (h *RuleHeartbeat) Record(ruleID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.counts[ruleID]++
}

func (h *RuleHeartbeat) RollWindow(now int64) []HeartbeatAlert {
	h.mu.Lock()
	defer h.mu.Unlock()
	if now-h.windowStart < h.windowMs {
		return nil
	}
	var alerts []HeartbeatAlert
	for id, exp := range h.expected {
		if exp <= 0 {
			continue
		}
		act := h.counts[id]
		ratio := float64(act) / float64(exp)
		if ratio < h.floorRatio {
			alerts = append(alerts, HeartbeatAlert{
				RuleID:    id,
				Expected:  exp,
				Actual:    act,
				Ratio:     ratio,
				WindowEnd: now,
			})
		}
	}
	h.counts = make(map[string]int64)
	h.windowStart = now
	return alerts
}
