package service

import (
	"context"
	"strings"
	"time"

	"github.com/chinwe/risk-platform/internal/agentgov"
	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/devicefp"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/regfunnel"
	"github.com/chinwe/risk-platform/internal/spaceguard"
	"github.com/chinwe/risk-platform/internal/ssf"
)

// WindowFeatureProvider serves sliding-window counters, 1m-bucketed HLL cardinality,
// SSF revocation signals, and DBSC session binding state from in-memory stores in
// standalone mode while letting caller-supplied request features override.
type WindowFeatureProvider struct {
	store      *feature.MemoryWindowStore
	ssfSignals ssf.SignalStore
	dbscStore  dbsc.Store
	agentGov   *agentgov.Governor
	regFunnel  *regfunnel.Manager
	deviceFP   *devicefp.Manager
	spaceGuard *spaceguard.Manager
	nowFunc    func() time.Time
}

func NewWindowFeatureProvider(store *feature.MemoryWindowStore, nowFunc func() time.Time) *WindowFeatureProvider {
	if nowFunc == nil {
		nowFunc = time.Now
	}
	return &WindowFeatureProvider{
		store:   store,
		nowFunc: nowFunc,
	}
}

func (p *WindowFeatureProvider) SetSSFSignalStore(store ssf.SignalStore) {
	if p == nil {
		return
	}
	p.ssfSignals = store
}

func (p *WindowFeatureProvider) SetDBSCStore(store dbsc.Store) {
	if p == nil {
		return
	}
	p.dbscStore = store
}

func (p *WindowFeatureProvider) SetAgentGovernor(gov *agentgov.Governor) {
	if p == nil {
		return
	}
	p.agentGov = gov
}

func (p *WindowFeatureProvider) SetRegFunnel(mgr *regfunnel.Manager) {
	if p == nil {
		return
	}
	p.regFunnel = mgr
}

func (p *WindowFeatureProvider) SetDeviceFP(mgr *devicefp.Manager) {
	if p == nil {
		return
	}
	p.deviceFP = mgr
}

func (p *WindowFeatureProvider) SetSpaceGuard(mgr *spaceguard.Manager) {
	if p == nil {
		return
	}
	p.spaceGuard = mgr
}

func PayloadString(payload map[string]any, key string) string {
	if payload == nil {
		return ""
	}
	if v, ok := payload[key].(string); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

func PayloadBool(payload map[string]any, key string) bool {
	if payload == nil {
		return false
	}
	if v, ok := payload[key].(bool); ok {
		return v
	}
	return false
}

func payloadInt64(payload map[string]any, key string) int64 {
	if payload == nil {
		return 0
	}
	switch v := payload[key].(type) {
	case int64:
		return v
	case int:
		return int64(v)
	case float64:
		return int64(v)
	default:
		return 0
	}
}

func ExtractDeviceFPInput(tenantID string, payload map[string]any) (string, *devicefp.FingerprintInput) {
	if payload == nil {
		return "", nil
	}
	devID := PayloadString(payload, "deviceId")
	if devID == "" {
		devID = PayloadString(payload, "did")
	}
	var fpIn *devicefp.FingerprintInput
	if raw, ok := payload["deviceFingerprint"].(map[string]any); ok && raw != nil {
		in := devicefp.FingerprintInput{
			TenantID:         tenantID,
			PopJKT:           PayloadString(raw, "popJkt"),
			SMBIOSHash:       PayloadString(raw, "smbiosHash"),
			DiskSNHash:       PayloadString(raw, "diskSnHash"),
			MachineGUIDHash:  PayloadString(raw, "machineGuidHash"),
			GPUHash:          PayloadString(raw, "gpuHash"),
			MonotonicCounter: payloadInt64(raw, "monotonicCounter"),
			ObservedAt:       payloadInt64(raw, "observedAt"),
		}
		if t := PayloadString(raw, "tenantId"); t != "" {
			in.TenantID = t
		}
		fpIn = &in
	}
	return devID, fpIn
}

func ResolveSessionID(req DecideRequest) string {
	if sid := strings.TrimSpace(req.SID); sid != "" {
		return sid
	}
	if req.Payload == nil {
		return ""
	}
	if raw, ok := req.Payload["sessionId"].(string); ok {
		if sid := strings.TrimSpace(raw); sid != "" {
			return sid
		}
	}
	if raw, ok := req.Payload["sid"].(string); ok {
		if sid := strings.TrimSpace(raw); sid != "" {
			return sid
		}
	}
	return ""
}

func (p *WindowFeatureProvider) Fetch(ctx context.Context, req DecideRequest) (map[string]any, error) {
	out := make(map[string]any, len(req.Features)+4)
	if p != nil {
		nowSec := p.nowFunc().Unix()
		if p.store != nil {
			eventType := req.EventType
			if eventType == "" {
				eventType = req.Action
			}
			spec := feature.LookupWindowSpec(eventType)
			key := feature.WindowKey(req.TenantID, req.SubjectID, spec.FeatureKey)
			if count := p.store.Count(key, spec, nowSec); count > 0 {
				out[spec.FeatureKey] = count
			}
			if hllSpec, ok := feature.LookupHLLSpec(eventType); ok {
				group := feature.ResolveHLLGroup(hllSpec, req.Payload)
				if group == "" && eventType == "video.live_view" {
					group = strings.TrimSpace(req.SubjectID)
				}
				if group != "" {
					hllKeys := feature.HLLBucketKeys(req.TenantID, group, hllSpec.FeatureKey, hllSpec, nowSec)
					out[hllSpec.FeatureKey] = p.store.CountHLL(hllKeys)
				}
			}
		}
		if p.ssfSignals != nil && req.SubjectID != "" {
			if lvl, err := p.ssfSignals.GetSignal(ctx, req.TenantID, req.SubjectID, nowSec); err == nil {
				switch lvl {
				case ssf.SignalCAEPChallenge:
					out["ssf_session_revoked"] = true
				case ssf.SignalRISCCompromised:
					out["ssf_session_revoked"] = true
					out["ssf_account_compromised"] = true
				}
			}
		}
		if p.dbscStore != nil {
			if sid := ResolveSessionID(req); sid != "" {
				if sess, ok, err := p.dbscStore.GetSession(ctx, req.TenantID, sid, nowSec); err == nil && ok {
					if req.SubjectID == "" || sess.SubjectID == "" || sess.SubjectID == req.SubjectID {
						out["dbsc_bound"] = true
					}
				}
			}
		}
		eventType := req.EventType
		if eventType == "" {
			eventType = req.Action
		}
		if eventType == "agent.tool_call" && p.agentGov != nil {
			if depth, escalated, approved, err := p.agentGov.AssessToolCall(ctx, req.TenantID, req.SubjectID, req.Payload); err == nil {
				out["agent_delegation_depth"] = depth
				out["agent_scope_escalated"] = escalated
				out["agent_hitl_approved"] = approved
			}
		}
		if eventType == "auth.reg_sms_send" && p.regFunnel != nil {
			token := PayloadString(req.Payload, "regStageToken")
			ip24 := PayloadString(req.Payload, "ip24")
			devID := PayloadString(req.Payload, "deviceId")
			if valid, err := p.regFunnel.ValidateStageToken(ctx, req.TenantID, token, ip24, devID, false); err == nil {
				out["reg_stage_valid"] = valid
			}
		}
		if eventType == "auth.reg_email_send" && p.regFunnel != nil {
			sessTok := PayloadString(req.Payload, "sendSessionToken")
			email := PayloadString(req.Payload, "email")
			ip24 := PayloadString(req.Payload, "ip24")
			devID := PayloadString(req.Payload, "deviceId")
			if assess, err := p.regFunnel.EvaluateSendCaptcha(ctx, req.TenantID, sessTok, email, ip24, devID); err == nil {
				out["reg_captcha_required"] = assess.CaptchaRequired
			}
		}
		if p.deviceFP != nil {
			devID, fpIn := ExtractDeviceFPInput(req.TenantID, req.Payload)
			if devID != "" || fpIn != nil {
				if cloneSuspected, sim, resolvedID, err := p.deviceFP.Assess(ctx, req.TenantID, devID, fpIn); err == nil && (resolvedID != "" || fpIn != nil) {
					out["dev_clone_suspected"] = cloneSuspected
					if resolvedID != "" {
						out["dev_fp_similarity"] = sim
					}
				}
			}
		}
		if eventType == "video.live_view" && p.spaceGuard != nil {
			_ = ApplySpaceGuard(ctx, p.spaceGuard, req, out)
		}
	}
	for k, v := range req.Features {
		out[k] = v
	}
	return out, nil
}

func ApplySpaceGuard(ctx context.Context, mgr *spaceguard.Manager, req DecideRequest, out map[string]any) error {
	if mgr == nil {
		return nil
	}
	privacyMaskOff := PayloadBool(req.Payload, "privacyMaskOff")
	if privacyMaskOff {
		out["video_privacy_mask_off"] = true
	}
	reqScope := PayloadString(req.Payload, "requiredScope")
	if reqScope == "" {
		if privacyMaskOff {
			reqScope = "privacy_control"
		} else {
			reqScope = "live_view"
		}
	}
	assess, err := mgr.Assess(ctx, spaceguard.AccessCheck{
		SubjectID:       req.SubjectID,
		SubjectTenantID: req.TenantID,
		TargetTenantID:  PayloadString(req.Payload, "targetTenantId"),
		SpaceID:         PayloadString(req.Payload, "spaceId"),
		CameraSN:        PayloadString(req.Payload, "cameraSn"),
		RequiredScope:   reqScope,
	})
	if err != nil {
		return err
	}
	out["space_cross_tenant"] = assess.CrossTenant
	out["space_installer_grant_valid"] = assess.GrantValid
	return nil
}
