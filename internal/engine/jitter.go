package engine

import "fmt"

// StableJitter implements deterministic per-(sid, ruleID) threshold jitter (control C-02).
// Unlike Go's randomized hash/maphash, this strictly mirrors Java's String.hashCode +
// Objects.hash(sid, ruleId) so multi-replica Go pods and Java/Go shadow deployments
// produce identical jitter buckets for the same session.
type StableJitter struct {
	pct float64
}

func NewStableJitter(pct float64) (*StableJitter, error) {
	if pct < 0 || pct > 0.5 {
		return nil, fmt.Errorf("jitter pct must be within [0, 0.5], got %v", pct)
	}
	return &StableJitter{pct: pct}, nil
}

func StandardJitter() *StableJitter {
	return &StableJitter{pct: 0.05}
}

func (j *StableJitter) Pct() float64 {
	return j.pct
}

func javaStringHash(s string) int32 {
	var h int32
	for _, r := range s {
		h = 31*h + int32(r)
	}
	return h
}

// Bucket returns a deterministic bucket in [-100, 100].
func (j *StableJitter) Bucket(sid, ruleID string) int {
	h := 31*(31+javaStringHash(sid)) + javaStringHash(ruleID)
	mod := int(h) % 201
	if mod < 0 {
		mod += 201
	}
	return mod - 100
}

// Factor returns a deterministic multiplier in [1-pct, 1+pct].
func (j *StableJitter) Factor(sid, ruleID string) float64 {
	return 1.0 + (float64(j.Bucket(sid, ruleID))/100.0)*j.pct
}

func (j *StableJitter) EffectiveThreshold(base float64, sid, ruleID string) float64 {
	return base * j.Factor(sid, ruleID)
}
