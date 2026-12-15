package metrics

import (
	"math"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHistogram_ObserveAndRenderCumulative(t *testing.T) {
	h := NewHistogram([]float64{0.01, 0.001, 0.005, 0.005, -1, 0, math.NaN(), math.Inf(1)})

	h.Observe(500 * time.Microsecond) // <= 0.001
	h.Observe(1 * time.Millisecond)   // <= 0.001 (boundary)
	h.Observe(3 * time.Millisecond)   // <= 0.005
	h.Observe(20 * time.Millisecond)  // > 0.01 (+Inf only)

	out := h.Render("test_latency_seconds", "Test latency histogram")

	expectedLines := []string{
		"# HELP test_latency_seconds Test latency histogram",
		"# TYPE test_latency_seconds histogram",
		`test_latency_seconds_bucket{le="0.001"} 2`,
		`test_latency_seconds_bucket{le="0.005"} 3`,
		`test_latency_seconds_bucket{le="0.01"} 3`,
		`test_latency_seconds_bucket{le="+Inf"} 4`,
		"test_latency_seconds_sum 0.0245",
		"test_latency_seconds_count 4",
	}
	for _, want := range expectedLines {
		if !strings.Contains(out, want) {
			t.Fatalf("missing expected line %q in:\n%s", want, out)
		}
	}
}

func TestHistogram_DefaultBucketsFallbackAndNegativeClamping(t *testing.T) {
	h := NewHistogram(nil)
	h.Observe(-50 * time.Millisecond)

	out := h.Render("clamped_seconds", "Clamped negative duration")
	if !strings.Contains(out, `clamped_seconds_bucket{le="0.0001"} 1`) {
		t.Fatalf("expected negative duration to clamp into smallest default bucket, got:\n%s", out)
	}
	if !strings.Contains(out, `clamped_seconds_bucket{le="+Inf"} 1`) {
		t.Fatalf("expected +Inf count 1, got:\n%s", out)
	}
	if !strings.Contains(out, "clamped_seconds_sum 0\n") {
		t.Fatalf("expected sum 0 for clamped negative duration, got:\n%s", out)
	}
	if !strings.Contains(out, "clamped_seconds_count 1\n") {
		t.Fatalf("expected count 1, got:\n%s", out)
	}
}

func TestHistogram_ConcurrentObserveAndRender(t *testing.T) {
	h := NewHistogram(DefaultLatencyBuckets)
	const workers = 8
	const perWorker = 500

	var wg sync.WaitGroup
	done := make(chan struct{})

	wg.Add(1)
	go func() {
		defer wg.Done()
		for {
			select {
			case <-done:
				return
			default:
				text := h.Render("concurrent_latency_seconds", "Concurrent test")
				assertMonotonicBuckets(t, text)
			}
		}
	}()

	var obsWG sync.WaitGroup
	for w := 0; w < workers; w++ {
		obsWG.Add(1)
		go func(id int) {
			defer obsWG.Done()
			for i := 0; i < perWorker; i++ {
				h.Observe(time.Duration((id*perWorker+i)%2000) * time.Microsecond)
			}
		}(w)
	}
	obsWG.Wait()
	close(done)
	wg.Wait()

	final := h.Render("concurrent_latency_seconds", "Concurrent test")
	assertMonotonicBuckets(t, final)

	wantTotal := strconv.Itoa(workers * perWorker)
	if !strings.Contains(final, `concurrent_latency_seconds_bucket{le="+Inf"} `+wantTotal+"\n") {
		t.Fatalf("expected +Inf=%s, got:\n%s", wantTotal, final)
	}
	if !strings.Contains(final, "concurrent_latency_seconds_count "+wantTotal+"\n") {
		t.Fatalf("expected count=%s, got:\n%s", wantTotal, final)
	}
}

func assertMonotonicBuckets(t *testing.T, rendered string) {
	t.Helper()
	var prev uint64
	for _, line := range strings.Split(rendered, "\n") {
		if !strings.Contains(line, "_bucket{") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			t.Fatalf("malformed bucket line: %q", line)
		}
		val, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			t.Fatalf("parse bucket count in %q: %v", line, err)
		}
		if val < prev {
			t.Fatalf("non-monotonic bucket count %d < %d in:\n%s", val, prev, rendered)
		}
		prev = val
	}
}
