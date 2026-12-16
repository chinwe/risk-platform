package feature

import (
	"fmt"
	"strings"
)

// WindowSpec defines the sliding-window counter shape for a normalized event type.
type WindowSpec struct {
	FeatureKey string
	BucketSec  int
	WindowSec  int
}

// HLLSpec defines the 1m-bucketed HyperLogLog distinct cardinality shape for an event type.
type HLLSpec struct {
	FeatureKey  string
	BucketSec   int
	WindowSec   int
	PayloadKeys []string
}

var defaultWindowSpec = WindowSpec{
	FeatureKey: "deny_cnt_uid",
	BucketSec:  10,
	WindowSec:  300,
}

var eventWindowSpecs = map[string]WindowSpec{
	"auth.login":             {FeatureKey: "login_fail_cnt_uid", BucketSec: 10, WindowSec: 300},
	"sms.send":               {FeatureKey: "sms_send_cnt_phone", BucketSec: 10, WindowSec: 3600},
	"auth.sms_send":          {FeatureKey: "sms_send_cnt_phone", BucketSec: 10, WindowSec: 3600},
	"video.play":             {FeatureKey: "ticket_issue_cnt_uid", BucketSec: 10, WindowSec: 3600},
	"agent.tool_call":        {FeatureKey: "agent_tool_call_cnt_1m", BucketSec: 10, WindowSec: 60},
	"device.credential_auth": {FeatureKey: "dev_cred_fail_sn", BucketSec: 10, WindowSec: 600},
	"device.provision":       {FeatureKey: "dev_bind_attempt_cnt_uid", BucketSec: 10, WindowSec: 600},
	"video.live_view":        {FeatureKey: "video_live_view_cnt_10m", BucketSec: 10, WindowSec: 600},
}

var eventHLLSpecs = map[string]HLLSpec{
	"auth.login": {
		FeatureKey:  "login_fail_accounts_ip24",
		BucketSec:   60,
		WindowSec:   3600,
		PayloadKeys: []string{"ip24", "ip"},
	},
	"sms.send": {
		FeatureKey:  "sms_distinct_phone_ip",
		BucketSec:   60,
		WindowSec:   3600,
		PayloadKeys: []string{"ip"},
	},
	"auth.sms_send": {
		FeatureKey:  "sms_distinct_phone_ip",
		BucketSec:   60,
		WindowSec:   3600,
		PayloadKeys: []string{"ip"},
	},
	"device.credential_auth": {
		FeatureKey:  "dev_cred_fail_distinct_sn_ip",
		BucketSec:   60,
		WindowSec:   600,
		PayloadKeys: []string{"ip"},
	},
	"video.live_view": {
		FeatureKey:  "video_distinct_cam_uid_10m",
		BucketSec:   60,
		WindowSec:   600,
		PayloadKeys: []string{"operatorId", "subjectId"},
	},
}

// LookupWindowSpec returns the canonical sliding-window specification for an event type.
func LookupWindowSpec(eventType string) WindowSpec {
	if spec, ok := eventWindowSpecs[eventType]; ok {
		return spec
	}
	return defaultWindowSpec
}

// LookupHLLSpec returns the distinct-cardinality HLL specification for an event type, if any.
func LookupHLLSpec(eventType string) (HLLSpec, bool) {
	spec, ok := eventHLLSpecs[eventType]
	return spec, ok
}

// WindowKey builds the canonical Redis / in-memory counter key for a tenant, subject, and feature.
func WindowKey(tenantID, subjectID, featureKey string) string {
	return fmt.Sprintf("risk:win:%s:%s:%s", tenantID, subjectID, featureKey)
}

// HLLBucketKeys builds the ordered 1m HLL bucket keys for a (tenantID, group, featureKey) tuple.
// KEYS[1] is the current bucket; all buckets share a Redis Cluster {tenant:group:featureKey} hash tag.
func HLLBucketKeys(tenantID, group, featureKey string, spec HLLSpec, nowSec int64) []string {
	bucketSec := int64(spec.BucketSec)
	if bucketSec <= 0 {
		bucketSec = 60
	}
	numBuckets := spec.WindowSec / int(bucketSec)
	if numBuckets < 1 {
		numBuckets = 1
	}
	curBucket := (nowSec / bucketSec) * bucketSec
	keys := make([]string, numBuckets)
	for i := 0; i < numBuckets; i++ {
		b := curBucket - int64(i)*bucketSec
		keys[i] = fmt.Sprintf("risk:hll:{%s:%s:%s}:%d", tenantID, group, featureKey, b)
	}
	return keys
}

// ResolveHLLGroup returns the first non-empty trimmed string value from payload matching spec.PayloadKeys.
func ResolveHLLGroup(spec HLLSpec, payload map[string]any) string {
	if len(payload) == 0 {
		return ""
	}
	for _, k := range spec.PayloadKeys {
		raw, ok := payload[k]
		if !ok || raw == nil {
			continue
		}
		if s, ok := raw.(string); ok {
			if trimmed := strings.TrimSpace(s); trimmed != "" {
				return trimmed
			}
		}
	}
	return ""
}
