package metrics

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// DefaultLatencyBuckets defines standard sub-millisecond to 1-second latency upper bounds in seconds.
var DefaultLatencyBuckets = []float64{
	0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01,
	0.025, 0.05, 0.1, 0.25, 0.5, 1.0,
}

// Histogram is a zero-dependency, lock-free Prometheus latency histogram.
type Histogram struct {
	buckets  []float64
	counts   []atomic.Uint64
	sumNanos atomic.Uint64
}

// NewHistogram constructs a Histogram with sorted, deduplicated positive upper bounds in seconds.
// If no valid positive bounds are supplied, it falls back to DefaultLatencyBuckets.
func NewHistogram(buckets []float64) *Histogram {
	clean := make([]float64, 0, len(buckets))
	for _, b := range buckets {
		if b > 0 && !math.IsNaN(b) && !math.IsInf(b, 0) {
			clean = append(clean, b)
		}
	}
	if len(clean) == 0 {
		clean = make([]float64, len(DefaultLatencyBuckets))
		copy(clean, DefaultLatencyBuckets)
	} else {
		sort.Float64s(clean)
		dedup := clean[:0]
		for _, b := range clean {
			if len(dedup) == 0 || b != dedup[len(dedup)-1] {
				dedup = append(dedup, b)
			}
		}
		clean = dedup
	}
	return &Histogram{
		buckets: clean,
		counts:  make([]atomic.Uint64, len(clean)+1),
	}
}

// Observe records a duration sample. Negative durations are clamped to zero.
func (h *Histogram) Observe(d time.Duration) {
	if h == nil {
		return
	}
	if d < 0 {
		d = 0
	}
	h.sumNanos.Add(uint64(d))

	secs := d.Seconds()
	for i, bound := range h.buckets {
		if secs <= bound {
			h.counts[i].Add(1)
			break
		}
	}
	h.counts[len(h.buckets)].Add(1)
}

// Render emits Prometheus / OpenMetrics text exposition format with cumulative bucket counts.
func (h *Histogram) Render(name, help string) string {
	if h == nil {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "# HELP %s %s\n", name, help)
	fmt.Fprintf(&b, "# TYPE %s histogram\n", name)

	var cumulative uint64
	for i, bound := range h.buckets {
		cumulative += h.counts[i].Load()
		le := strconv.FormatFloat(bound, 'g', -1, 64)
		fmt.Fprintf(&b, "%s_bucket{le=%q} %d\n", name, le, cumulative)
	}
	total := h.counts[len(h.buckets)].Load()
	if cumulative > total {
		total = cumulative
	}
	fmt.Fprintf(&b, "%s_bucket{le=\"+Inf\"} %d\n", name, total)

	sumSec := float64(h.sumNanos.Load()) / 1e9
	fmt.Fprintf(&b, "%s_sum %s\n", name, strconv.FormatFloat(sumSec, 'g', -1, 64))
	fmt.Fprintf(&b, "%s_count %d\n", name, total)
	return b.String()
}
