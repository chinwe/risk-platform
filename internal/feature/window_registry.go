package feature

import "fmt"

// WindowSpec defines the sliding-window counter shape for a normalized event type.
type WindowSpec struct {
	FeatureKey string
	BucketSec  int
	WindowSec  int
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
}

// LookupWindowSpec returns the canonical sliding-window specification for an event type.
func LookupWindowSpec(eventType string) WindowSpec {
	if spec, ok := eventWindowSpecs[eventType]; ok {
		return spec
	}
	return defaultWindowSpec
}

// WindowKey builds the canonical Redis / in-memory counter key for a tenant, subject, and feature.
func WindowKey(tenantID, subjectID, featureKey string) string {
	return fmt.Sprintf("risk:win:%s:%s:%s", tenantID, subjectID, featureKey)
}
