package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/chinwe/risk-platform/internal/adapter/audit"
	"github.com/chinwe/risk-platform/internal/adapter/jwks"
	redisadapter "github.com/chinwe/risk-platform/internal/adapter/redis"
	"github.com/chinwe/risk-platform/internal/agentgov"
	"github.com/chinwe/risk-platform/internal/dbsc"
	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/devicefp"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/feature"
	"github.com/chinwe/risk-platform/internal/regfunnel"
	"github.com/chinwe/risk-platform/internal/server"
	"github.com/chinwe/risk-platform/internal/service"
	"github.com/chinwe/risk-platform/internal/spaceguard"
	"github.com/chinwe/risk-platform/internal/ssf"
)

type loggingActionSink struct {
	mem    *ssf.MemoryActionSink
	logger *slog.Logger
}

func (s *loggingActionSink) Emit(ctx context.Context, action ssf.RevocationAction) error {
	if err := s.mem.Emit(ctx, action); err != nil {
		return err
	}
	s.logger.Info("ssf revocation action",
		"action", action.Action,
		"event_type", action.EventType,
		"jti", action.JTI,
		"issuer", action.Issuer,
		"subject_id", action.Subject.ID,
		"subject_sub", action.Subject.Sub,
	)
	return nil
}

type jsonlEventRecord struct {
	PartitionKey string `json:"partitionKey"`
	ssf.RevocationEvent
}

type jsonlEventPublisher struct {
	mu   sync.Mutex
	file *os.File
}

func newJSONLEventPublisher(path string) (*jsonlEventPublisher, error) {
	if dir := filepath.Dir(path); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return nil, err
		}
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &jsonlEventPublisher{file: f}, nil
}

func (p *jsonlEventPublisher) Publish(_ context.Context, partitionKey string, ev ssf.RevocationEvent) error {
	raw, err := json.Marshal(jsonlEventRecord{
		PartitionKey:    partitionKey,
		RevocationEvent: ev,
	})
	if err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil {
		return nil
	}
	if _, err := p.file.Write(append(raw, '\n')); err != nil {
		return err
	}
	return nil
}

func (p *jsonlEventPublisher) Close() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.file == nil {
		return nil
	}
	err := p.file.Close()
	p.file = nil
	return err
}

type loggingEventPublisher struct {
	logger *slog.Logger
}

func (p *loggingEventPublisher) Publish(_ context.Context, partitionKey string, ev ssf.RevocationEvent) error {
	p.logger.Info("ssf eventbus publish",
		"partition_key", partitionKey,
		"event_id", ev.EventID,
		"event_type", ev.EventType,
		"action", ev.Action,
		"tenant_id", ev.TenantID,
		"subject_id", ev.SubjectID,
	)
	return nil
}

func resolveFlagOrEnv(flagVal, envKey string) string {
	if v := strings.TrimSpace(flagVal); v != "" {
		return v
	}
	return strings.TrimSpace(os.Getenv(envKey))
}

func defaultReplicaID() string {
	host, err := os.Hostname()
	if err != nil || strings.TrimSpace(host) == "" {
		host = "risk-service"
	}
	return fmt.Sprintf("%s-%d", host, os.Getpid())
}

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	adminAddr := flag.String("admin-addr", "", "Control-plane HTTP listen address for policy routing admin API (falls back to ADMIN_ADDR)")
	adminToken := flag.String("admin-token", "", "Bearer token for policy routing admin API (falls back to ADMIN_TOKEN)")
	rulesDir := flag.String("rules-dir", "./configs/rules", "Directory containing rule YAML files")
	version := flag.String("rule-version", "v1.0.0", "Initial ruleset version")
	candidateRulesDir := flag.String("candidate-rules-dir", "", "Directory containing candidate rule YAML files (falls back to CANDIDATE_RULES_DIR)")
	candidateVersion := flag.String("candidate-version", "candidate-v1", "Candidate ruleset version (falls back to CANDIDATE_VERSION)")
	routingMode := flag.String("routing-mode", "primary_only", "Policy routing mode: primary_only, shadow, canary (falls back to ROUTING_MODE)")
	canaryPct := flag.Float64("canary-pct", 0, "Canary traffic percentage 0..100 (falls back to CANARY_PCT)")
	shadowNonCanary := flag.Bool("shadow-non-canary", false, "Run shadow evaluation for non-canary traffic in canary mode (falls back to SHADOW_NON_CANARY)")
	ssfSecret := flag.String("ssf-hmac-secret", "", "HS256 secret for POST /v1/signals/ssf (falls back to SSF_HMAC_SECRET)")
	ssfJWKSURL := flag.String("ssf-jwks-url", "", "JWKS HTTP URL for RS256/ES256 SET verification (falls back to SSF_JWKS_URL)")
	ssfJWKSFile := flag.String("ssf-jwks-file", "", "Static JWKS JSON file path for RS256/ES256 SET verification (falls back to SSF_JWKS_FILE)")
	ssfJWKSCacheTTL := flag.Duration("ssf-jwks-cache-ttl", 5*time.Minute, "JWKS cache TTL (falls back to SSF_JWKS_CACHE_TTL)")
	ssfSignalTTL := flag.Duration("ssf-signal-ttl", 30*time.Minute, "TTL for SSF reverse-write signals (falls back to SSF_SIGNAL_TTL)")
	ssfEventBusJSONL := flag.String("ssf-eventbus-jsonl", "", "JSONL file path for async SSF EventPublisher output (falls back to SSF_EVENTBUS_JSONL)")
	ssfIssuers := flag.String("ssf-issuers", "", "Comma-separated allowed SSF SET issuers")
	ssfAudience := flag.String("ssf-audience", "https://risk-service.local/v1/signals/ssf", "Expected SSF SET audience")
	dbscTTL := flag.Duration("dbsc-ttl", 24*time.Hour, "TTL for DBSC bound sessions (falls back to DBSC_TTL)")
	dbscChallengeTTL := flag.Duration("dbsc-challenge-ttl", 2*time.Minute, "TTL for DBSC single-use challenges (falls back to DBSC_CHALLENGE_TTL)")
	agentMaxDelegationDepth := flag.Int("agent-max-delegation-depth", 3, "Max allowed AI Agent OBO delegation chain depth (falls back to AGENT_MAX_DELEGATION_DEPTH)")
	agentHITLTTL := flag.Duration("agent-hitl-ttl", 5*time.Minute, "TTL for AI Agent HITL approval tickets (falls back to AGENT_HITL_TTL)")
	regOTPPepper := flag.String("reg-otp-pepper", "", "HMAC-SHA256 pepper for zero-plaintext registration OTPs (falls back to REG_OTP_PEPPER)")
	regStageTTL := flag.Duration("reg-stage-ttl", 10*time.Minute, "TTL for Email->SMS registration stage tokens (falls back to REG_STAGE_TTL)")
	regOTPTTL := flag.Duration("reg-otp-ttl", 5*time.Minute, "TTL for registration OTP codes (falls back to REG_OTP_TTL)")
	deviceFPMergeThreshold := flag.Float64("devicefp-merge-threshold", 0.70, "Similarity threshold for fuzzy device fingerprint merge (falls back to DEVICEFP_MERGE_THRESHOLD)")
	deviceFPForkWindow := flag.Duration("devicefp-fork-window", 30*time.Minute, "Time window for device hardware fork clone detection (falls back to DEVICEFP_FORK_WINDOW)")
	spaceGrantTTL := flag.Duration("space-grant-ttl", 2*time.Hour, "Default TTL for temporary PRO installer cross-tenant space grants (falls back to SPACE_GRANT_TTL)")
	redisAddr := flag.String("redis-addr", "", "Redis server address for sliding-window features (falls back to REDIS_ADDR)")
	redisPassword := flag.String("redis-password", "", "Redis AUTH password (falls back to REDIS_PASSWORD)")
	replicaID := flag.String("replica-id", "", "Replica identifier for distributed degrade lease sync (falls back to REPLICA_ID, default hostname-pid)")
	degradeSyncInterval := flag.Duration("degrade-sync-interval", 2*time.Second, "Background interval for Redis degrade lease sync (falls back to DEGRADE_SYNC_INTERVAL)")
	degradeLeaseTTL := flag.Duration("degrade-lease-ttl", 10*time.Second, "Lease TTL for distributed degrade state in Redis (falls back to DEGRADE_LEASE_TTL)")
	policySyncInterval := flag.Duration("policy-sync-interval", 2*time.Second, "Background interval for Redis policy routing sync (falls back to POLICY_SYNC_INTERVAL)")
	readyzCheckRedis := flag.Bool("readyz-check-redis", false, "Check Redis connectivity in /readyz (falls back to READYZ_CHECK_REDIS)")
	ingestMaxInFlight := flag.Int("ingest-max-inflight", 64, "Max concurrent in-flight event ingest writes (falls back to INGEST_MAX_INFLIGHT)")
	decisionIdempMaxEntries := flag.Int("decision-idemp-max-entries", service.DefaultMaxIdempEntries, "Max local cached decision idempotency entries before eviction (falls back to DECISION_IDEMP_MAX_ENTRIES)")
	decisionIdempTTL := flag.Duration("decision-idemp-ttl", time.Duration(service.IdempotencyTTLMs)*time.Millisecond, "TTL for decision idempotency cache entries (falls back to DECISION_IDEMP_TTL)")
	decisionStoreTTL := flag.Duration("decision-store-ttl", redisadapter.DefaultDecisionStoreTTL, "TTL for Redis-backed decision snapshots used by cross-pod /v1/risk/replay (falls back to DECISION_STORE_TTL)")
	auditJSONL := flag.String("audit-jsonl", "", "JSONL file path for async decision audit persistence (falls back to AUDIT_JSONL)")
	shutdownDrainDelay := flag.Duration("shutdown-drain-delay", 0, "Delay after marking /readyz unready before HTTP shutdown (falls back to SHUTDOWN_DRAIN_DELAY)")
	flag.Parse()

	explicitFlags := make(map[string]bool)
	flag.Visit(func(f *flag.Flag) {
		explicitFlags[f.Name] = true
	})

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

	resolvedAdminAddr := resolveFlagOrEnv(*adminAddr, "ADMIN_ADDR")
	resolvedAdminToken := resolveFlagOrEnv(*adminToken, "ADMIN_TOKEN")
	if resolvedAdminAddr != "" && resolvedAdminToken == "" {
		logger.Error("admin-addr requires non-empty admin-token")
		os.Exit(1)
	}

	resolvedReplicaID := resolveFlagOrEnv(*replicaID, "REPLICA_ID")
	if resolvedReplicaID == "" {
		resolvedReplicaID = defaultReplicaID()
	}

	resolvedSyncInterval := *degradeSyncInterval
	if !explicitFlags["degrade-sync-interval"] {
		if envVal := resolveFlagOrEnv("", "DEGRADE_SYNC_INTERVAL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DEGRADE_SYNC_INTERVAL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedSyncInterval = parsed
		}
	}
	if resolvedSyncInterval <= 0 {
		logger.Error("degrade-sync-interval must be positive", "value", resolvedSyncInterval)
		os.Exit(1)
	}

	resolvedLeaseTTL := *degradeLeaseTTL
	if !explicitFlags["degrade-lease-ttl"] {
		if envVal := resolveFlagOrEnv("", "DEGRADE_LEASE_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DEGRADE_LEASE_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedLeaseTTL = parsed
		}
	}
	if resolvedLeaseTTL <= 0 {
		logger.Error("degrade-lease-ttl must be positive", "value", resolvedLeaseTTL)
		os.Exit(1)
	}

	resolvedPolicySyncInterval := *policySyncInterval
	if !explicitFlags["policy-sync-interval"] {
		if envVal := resolveFlagOrEnv("", "POLICY_SYNC_INTERVAL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid POLICY_SYNC_INTERVAL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedPolicySyncInterval = parsed
		}
	}
	if resolvedPolicySyncInterval <= 0 {
		logger.Error("policy-sync-interval must be positive", "value", resolvedPolicySyncInterval)
		os.Exit(1)
	}

	resolvedReadyzCheckRedis := *readyzCheckRedis
	if !explicitFlags["readyz-check-redis"] {
		if envVal := resolveFlagOrEnv("", "READYZ_CHECK_REDIS"); envVal != "" {
			parsed, err := strconv.ParseBool(envVal)
			if err != nil {
				logger.Error("invalid READYZ_CHECK_REDIS", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedReadyzCheckRedis = parsed
		}
	}

	resolvedShutdownDrainDelay := *shutdownDrainDelay
	if !explicitFlags["shutdown-drain-delay"] {
		if envVal := resolveFlagOrEnv("", "SHUTDOWN_DRAIN_DELAY"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid SHUTDOWN_DRAIN_DELAY", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedShutdownDrainDelay = parsed
		}
	}
	if resolvedShutdownDrainDelay < 0 {
		logger.Error("shutdown-drain-delay must be non-negative", "value", resolvedShutdownDrainDelay)
		os.Exit(1)
	}

	resolvedJWKSCacheTTL := *ssfJWKSCacheTTL
	if !explicitFlags["ssf-jwks-cache-ttl"] {
		if envVal := resolveFlagOrEnv("", "SSF_JWKS_CACHE_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid SSF_JWKS_CACHE_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedJWKSCacheTTL = parsed
		}
	}
	if resolvedJWKSCacheTTL <= 0 {
		logger.Error("ssf-jwks-cache-ttl must be positive", "value", resolvedJWKSCacheTTL)
		os.Exit(1)
	}

	resolvedSSFSignalTTL := *ssfSignalTTL
	if !explicitFlags["ssf-signal-ttl"] {
		if envVal := resolveFlagOrEnv("", "SSF_SIGNAL_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid SSF_SIGNAL_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedSSFSignalTTL = parsed
		}
	}
	if resolvedSSFSignalTTL <= 0 {
		logger.Error("ssf-signal-ttl must be positive", "value", resolvedSSFSignalTTL)
		os.Exit(1)
	}

	resolvedDBSCTTL := *dbscTTL
	if !explicitFlags["dbsc-ttl"] {
		if envVal := resolveFlagOrEnv("", "DBSC_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DBSC_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedDBSCTTL = parsed
		}
	}
	if resolvedDBSCTTL <= 0 {
		logger.Error("dbsc-ttl must be positive", "value", resolvedDBSCTTL)
		os.Exit(1)
	}

	resolvedDBSCChallengeTTL := *dbscChallengeTTL
	if !explicitFlags["dbsc-challenge-ttl"] {
		if envVal := resolveFlagOrEnv("", "DBSC_CHALLENGE_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DBSC_CHALLENGE_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedDBSCChallengeTTL = parsed
		}
	}
	if resolvedDBSCChallengeTTL <= 0 {
		logger.Error("dbsc-challenge-ttl must be positive", "value", resolvedDBSCChallengeTTL)
		os.Exit(1)
	}

	resolvedAgentMaxDepth := *agentMaxDelegationDepth
	if !explicitFlags["agent-max-delegation-depth"] {
		if envVal := resolveFlagOrEnv("", "AGENT_MAX_DELEGATION_DEPTH"); envVal != "" {
			parsed, err := strconv.Atoi(envVal)
			if err != nil {
				logger.Error("invalid AGENT_MAX_DELEGATION_DEPTH", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedAgentMaxDepth = parsed
		}
	}
	if resolvedAgentMaxDepth <= 0 {
		logger.Error("agent-max-delegation-depth must be positive", "value", resolvedAgentMaxDepth)
		os.Exit(1)
	}

	resolvedAgentHITLTTL := *agentHITLTTL
	if !explicitFlags["agent-hitl-ttl"] {
		if envVal := resolveFlagOrEnv("", "AGENT_HITL_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid AGENT_HITL_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedAgentHITLTTL = parsed
		}
	}
	if resolvedAgentHITLTTL <= 0 {
		logger.Error("agent-hitl-ttl must be positive", "value", resolvedAgentHITLTTL)
		os.Exit(1)
	}

	resolvedRegOTPPepper := resolveFlagOrEnv(*regOTPPepper, "REG_OTP_PEPPER")
	if resolvedRegOTPPepper == "" {
		resolvedRegOTPPepper = "dev-reg-otp-pepper"
	}

	resolvedRegStageTTL := *regStageTTL
	if !explicitFlags["reg-stage-ttl"] {
		if envVal := resolveFlagOrEnv("", "REG_STAGE_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid REG_STAGE_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedRegStageTTL = parsed
		}
	}
	if resolvedRegStageTTL <= 0 {
		logger.Error("reg-stage-ttl must be positive", "value", resolvedRegStageTTL)
		os.Exit(1)
	}

	resolvedRegOTPTTL := *regOTPTTL
	if !explicitFlags["reg-otp-ttl"] {
		if envVal := resolveFlagOrEnv("", "REG_OTP_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid REG_OTP_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedRegOTPTTL = parsed
		}
	}
	if resolvedRegOTPTTL <= 0 {
		logger.Error("reg-otp-ttl must be positive", "value", resolvedRegOTPTTL)
		os.Exit(1)
	}

	resolvedDeviceFPMergeThreshold := *deviceFPMergeThreshold
	if !explicitFlags["devicefp-merge-threshold"] {
		if envVal := resolveFlagOrEnv("", "DEVICEFP_MERGE_THRESHOLD"); envVal != "" {
			parsed, err := strconv.ParseFloat(envVal, 64)
			if err != nil {
				logger.Error("invalid DEVICEFP_MERGE_THRESHOLD", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedDeviceFPMergeThreshold = parsed
		}
	}
	if math.IsNaN(resolvedDeviceFPMergeThreshold) || math.IsInf(resolvedDeviceFPMergeThreshold, 0) || resolvedDeviceFPMergeThreshold <= 0 || resolvedDeviceFPMergeThreshold > 1 {
		logger.Error("devicefp-merge-threshold out of range (0, 1]", "value", resolvedDeviceFPMergeThreshold)
		os.Exit(1)
	}

	resolvedDeviceFPForkWindow := *deviceFPForkWindow
	if !explicitFlags["devicefp-fork-window"] {
		if envVal := resolveFlagOrEnv("", "DEVICEFP_FORK_WINDOW"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DEVICEFP_FORK_WINDOW", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedDeviceFPForkWindow = parsed
		}
	}
	if resolvedDeviceFPForkWindow <= 0 {
		logger.Error("devicefp-fork-window must be positive", "value", resolvedDeviceFPForkWindow)
		os.Exit(1)
	}

	resolvedSpaceGrantTTL := *spaceGrantTTL
	if !explicitFlags["space-grant-ttl"] {
		if envVal := resolveFlagOrEnv("", "SPACE_GRANT_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid SPACE_GRANT_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedSpaceGrantTTL = parsed
		}
	}
	if resolvedSpaceGrantTTL <= 0 {
		logger.Error("space-grant-ttl must be positive", "value", resolvedSpaceGrantTTL)
		os.Exit(1)
	}

	maxInFlight := *ingestMaxInFlight
	if !explicitFlags["ingest-max-inflight"] {
		if envVal := resolveFlagOrEnv("", "INGEST_MAX_INFLIGHT"); envVal != "" {
			parsed, err := strconv.Atoi(envVal)
			if err != nil {
				logger.Error("invalid INGEST_MAX_INFLIGHT", "value", envVal, "err", err)
				os.Exit(1)
			}
			maxInFlight = parsed
		}
	}
	if maxInFlight <= 0 {
		logger.Error("ingest-max-inflight must be positive", "value", maxInFlight)
		os.Exit(1)
	}

	resolvedIdempMaxEntries := *decisionIdempMaxEntries
	if !explicitFlags["decision-idemp-max-entries"] {
		if envVal := resolveFlagOrEnv("", "DECISION_IDEMP_MAX_ENTRIES"); envVal != "" {
			parsed, err := strconv.Atoi(envVal)
			if err != nil {
				logger.Error("invalid DECISION_IDEMP_MAX_ENTRIES", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedIdempMaxEntries = parsed
		}
	}
	if resolvedIdempMaxEntries <= 0 {
		logger.Error("decision-idemp-max-entries must be positive", "value", resolvedIdempMaxEntries)
		os.Exit(1)
	}

	resolvedIdempTTL := *decisionIdempTTL
	if !explicitFlags["decision-idemp-ttl"] {
		if envVal := resolveFlagOrEnv("", "DECISION_IDEMP_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DECISION_IDEMP_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedIdempTTL = parsed
		}
	}
	if resolvedIdempTTL <= 0 {
		logger.Error("decision-idemp-ttl must be positive", "value", resolvedIdempTTL)
		os.Exit(1)
	}

	resolvedDecisionStoreTTL := *decisionStoreTTL
	if !explicitFlags["decision-store-ttl"] {
		if envVal := resolveFlagOrEnv("", "DECISION_STORE_TTL"); envVal != "" {
			parsed, err := time.ParseDuration(envVal)
			if err != nil {
				logger.Error("invalid DECISION_STORE_TTL", "value", envVal, "err", err)
				os.Exit(1)
			}
			resolvedDecisionStoreTTL = parsed
		}
	}
	if resolvedDecisionStoreTTL <= 0 {
		logger.Error("decision-store-ttl must be positive", "value", resolvedDecisionStoreTTL)
		os.Exit(1)
	}

	candDir := resolveFlagOrEnv(*candidateRulesDir, "CANDIDATE_RULES_DIR")
	candVer := *candidateVersion
	if !explicitFlags["candidate-version"] {
		if envVal := resolveFlagOrEnv("", "CANDIDATE_VERSION"); envVal != "" {
			candVer = envVal
		}
	}
	modeStr := *routingMode
	if !explicitFlags["routing-mode"] {
		if envVal := resolveFlagOrEnv("", "ROUTING_MODE"); envVal != "" {
			modeStr = envVal
		}
	}
	mode := engine.RoutingMode(strings.TrimSpace(modeStr))
	if !mode.Valid() {
		logger.Error("invalid routing mode", "mode", modeStr)
		os.Exit(1)
	}

	pct := *canaryPct
	if !explicitFlags["canary-pct"] {
		if envVal := resolveFlagOrEnv("", "CANARY_PCT"); envVal != "" {
			parsed, err := strconv.ParseFloat(envVal, 64)
			if err != nil {
				logger.Error("invalid CANARY_PCT", "value", envVal, "err", err)
				os.Exit(1)
			}
			pct = parsed
		}
	}
	if math.IsNaN(pct) || math.IsInf(pct, 0) || pct < 0 || pct > 100 {
		logger.Error("canary-pct out of range [0, 100]", "value", pct)
		os.Exit(1)
	}
	canaryBP := int(math.Round(pct * 100))

	shadowNonCan := *shadowNonCanary
	if !explicitFlags["shadow-non-canary"] {
		if envVal := resolveFlagOrEnv("", "SHADOW_NON_CANARY"); envVal != "" {
			parsed, err := strconv.ParseBool(envVal)
			if err != nil {
				logger.Error("invalid SHADOW_NON_CANARY", "value", envVal, "err", err)
				os.Exit(1)
			}
			shadowNonCan = parsed
		}
	}

	sandbox, err := engine.NewSafeExpressions(engine.StandardJitter())
	if err != nil {
		logger.Error("init cel sandbox failed", "err", err)
		os.Exit(1)
	}
	compiler, err := engine.NewRuleCompiler(sandbox)
	if err != nil {
		logger.Error("init rule compiler failed", "err", err)
		os.Exit(1)
	}

	specs, err := engine.LoadRulesFromDir(*rulesDir)
	if err != nil {
		logger.Error("load rules failed", "dir", *rulesDir, "err", err)
		os.Exit(1)
	}
	ruleSet, err := compiler.CompileAll(*version, specs)
	if err != nil {
		logger.Error("rule compile gate rejected startup", "err", err)
		os.Exit(1)
	}
	logger.Info("compiled ruleset", "version", ruleSet.Version, "count", len(ruleSet.Rules))

	var candidateRS *engine.RuleSet
	if candDir != "" {
		candSpecs, err := engine.LoadRulesFromDir(candDir)
		if err != nil {
			logger.Error("load candidate rules failed", "dir", candDir, "err", err)
			os.Exit(1)
		}
		candidateRS, err = compiler.CompileAll(candVer, candSpecs)
		if err != nil {
			logger.Error("candidate rule compile gate rejected startup", "err", err)
			os.Exit(1)
		}
		logger.Info("compiled candidate ruleset", "version", candidateRS.Version, "count", len(candidateRS.Rules))
	}

	eng := engine.NewRuleEngine(ruleSet, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())

	var fp service.FeatureProvider
	var redisFP *redisadapter.FeatureProvider
	var redisClient *redisadapter.Client
	var leaseSyncer degrade.ClusterLeaseSyncer
	var policyRoutingStore engine.PolicyRoutingStore
	var ssfReplayStore ssf.ReplayStore
	var ingestor *feature.Ingestor
	var ssfSignals ssf.SignalStore
	var ssfInvalidator ssf.CacheInvalidator
	var dbscStore dbsc.Store
	var dbscInvalidator dbsc.CacheInvalidator
	var agentApprovalStore agentgov.ApprovalStore
	var agentGov *agentgov.Governor
	var regFunnelStore regfunnel.Store
	var regFunnelMgr *regfunnel.Manager
	var deviceFPStore devicefp.Store
	var deviceFPMgr *devicefp.Manager
	var spaceGrantStore spaceguard.Store
	var spaceGuardMgr *spaceguard.Manager
	if rAddr := resolveFlagOrEnv(*redisAddr, "REDIS_ADDR"); rAddr != "" {
		rPass := resolveFlagOrEnv(*redisPassword, "REDIS_PASSWORD")
		client := redisadapter.NewClient(rAddr, rPass, 500*time.Millisecond)
		redisClient = client
		ssfSignals = redisadapter.NewSSFSignalStore(client)
		dbscStore = redisadapter.NewDBSCStore(client)
		agentApprovalStore = redisadapter.NewAgentApprovalStore(client)
		redisFP = redisadapter.NewFeatureProvider(redisadapter.Config{
			Runner:     client,
			Degrade:    sm,
			SSFSignals: ssfSignals,
			DBSCStore:  dbscStore,
		})
		agentGov = agentgov.NewGovernor(agentgov.Config{
			Store:       agentApprovalStore,
			Invalidator: redisFP,
			MaxDepth:    resolvedAgentMaxDepth,
			ApprovalTTL: resolvedAgentHITLTTL,
		})
		redisFP.SetAgentGovernor(agentGov)
		regFunnelStore = redisadapter.NewRegFunnelStore(client)
		regFunnelMgr = regfunnel.NewManager(regfunnel.Config{
			Store:    regFunnelStore,
			Pepper:   resolvedRegOTPPepper,
			OTPTTL:   resolvedRegOTPTTL,
			StageTTL: resolvedRegStageTTL,
		})
		redisFP.SetRegFunnel(regFunnelMgr)
		deviceFPStore = redisadapter.NewDeviceFPStore(client)
		deviceFPMgr = devicefp.NewManager(devicefp.Config{
			Store:          deviceFPStore,
			MergeThreshold: resolvedDeviceFPMergeThreshold,
			ForkWindow:     resolvedDeviceFPForkWindow,
		})
		redisFP.SetDeviceFP(deviceFPMgr)
		spaceGrantStore = redisadapter.NewSpaceGrantStore(client)
		spaceGuardMgr = spaceguard.NewManager(spaceGrantStore, resolvedSpaceGrantTTL, nil)
		redisFP.SetSpaceGuard(spaceGuardMgr)
		fp = redisFP
		ssfInvalidator = redisFP
		dbscInvalidator = redisFP
		leaseSyncer = redisadapter.NewDegradeLeaseStore(client)
		policyRoutingStore = redisadapter.NewPolicyRoutingStore(client)
		idempStore := redisadapter.NewIdempStore(client)
		ssfReplayStore = idempStore
		winBackend := redisadapter.NewWindowBackend(client)
		ingestor = feature.NewIngestor(feature.IngestorConfig{
			Backend:          winBackend,
			HLL:              winBackend,
			Invalidator:      redisFP,
			IdempotencyStore: idempStore,
			MaxInFlight:      maxInFlight,
		})
		logger.Info("redis feature provider enabled", "addr", rAddr)
	} else {
		memWin := feature.NewMemoryWindowStore()
		ssfSignals = ssf.NewMemorySignalStore()
		dbscStore = dbsc.NewMemoryStore()
		agentApprovalStore = agentgov.NewMemoryApprovalStore()
		agentGov = agentgov.NewGovernor(agentgov.Config{
			Store:       agentApprovalStore,
			MaxDepth:    resolvedAgentMaxDepth,
			ApprovalTTL: resolvedAgentHITLTTL,
		})
		winFP := service.NewWindowFeatureProvider(memWin, nil)
		winFP.SetSSFSignalStore(ssfSignals)
		winFP.SetDBSCStore(dbscStore)
		winFP.SetAgentGovernor(agentGov)
		regFunnelStore = regfunnel.NewMemoryStore()
		regFunnelMgr = regfunnel.NewManager(regfunnel.Config{
			Store:    regFunnelStore,
			Pepper:   resolvedRegOTPPepper,
			OTPTTL:   resolvedRegOTPTTL,
			StageTTL: resolvedRegStageTTL,
		})
		winFP.SetRegFunnel(regFunnelMgr)
		deviceFPStore = devicefp.NewMemoryStore()
		deviceFPMgr = devicefp.NewManager(devicefp.Config{
			Store:          deviceFPStore,
			MergeThreshold: resolvedDeviceFPMergeThreshold,
			ForkWindow:     resolvedDeviceFPForkWindow,
		})
		winFP.SetDeviceFP(deviceFPMgr)
		spaceGrantStore = spaceguard.NewMemoryStore()
		spaceGuardMgr = spaceguard.NewManager(spaceGrantStore, resolvedSpaceGrantTTL, nil)
		winFP.SetSpaceGuard(spaceGuardMgr)
		fp = winFP
		ingestor = feature.NewIngestor(feature.IngestorConfig{
			Backend:     memWin,
			HLL:         memWin,
			MaxInFlight: maxInFlight,
		})
	}

	coord := degrade.NewCoordinator(degrade.CoordinatorConfig{
		Machine:   sm,
		Syncer:    leaseSyncer,
		ReplicaID: resolvedReplicaID,
		LeaseTTL:  resolvedLeaseTTL,
	})

	var localStore service.DecisionStore = service.NewMemoryDecisionStore()
	var auditStore *audit.JSONLDecisionStore
	if aPath := resolveFlagOrEnv(*auditJSONL, "AUDIT_JSONL"); aPath != "" {
		auditStore, err = audit.NewJSONLDecisionStore(audit.Config{Path: aPath})
		if err != nil {
			logger.Error("init audit jsonl store failed", "path", aPath, "err", err)
			os.Exit(1)
		}
		localStore = auditStore
		logger.Info("audit jsonl store enabled", "path", aPath)
	}

	var store service.DecisionStore = localStore
	var redisDecisionStore *redisadapter.DecisionStore
	if redisClient != nil {
		redisDecisionStore = redisadapter.NewDecisionStore(redisClient, resolvedDecisionStoreTTL)
		store = service.NewTieredDecisionStore(localStore, redisDecisionStore)
		logger.Info("distributed decision store and idempotency enabled",
			"decision_store_ttl", resolvedDecisionStoreTTL.String(),
			"idemp_ttl", resolvedIdempTTL.String(),
			"idemp_max_entries", resolvedIdempMaxEntries,
		)
	}

	svc := service.NewRiskDecideService(eng, fp, sm, store)
	svc.SetReplicaID(resolvedReplicaID)
	svc.SetIdempotencyLimits(resolvedIdempMaxEntries, resolvedIdempTTL)
	if redisDecisionStore != nil {
		svc.SetIdempotencyStore(redisDecisionStore)
	}
	svc.SetDegradeSource(coord)
	if err := svc.Router().Swap(&engine.PolicySnapshot{
		Primary:           ruleSet,
		Candidate:         candidateRS,
		Mode:              mode,
		CanaryBasisPoints: canaryBP,
		ShadowNonCanary:   shadowNonCan,
	}); err != nil {
		logger.Error("invalid policy routing config", "err", err)
		os.Exit(1)
	}
	if policyRoutingStore != nil {
		syncPolicyRoutingOnce(context.Background(), svc.Router(), policyRoutingStore, logger)
	}

	dbscVerifier := dbsc.NewVerifier(dbsc.Config{
		Store:        dbscStore,
		Invalidator:  dbscInvalidator,
		SessionTTL:   resolvedDBSCTTL,
		ChallengeTTL: resolvedDBSCChallengeTTL,
	})

	srv := server.NewHTTPServer(svc)
	srv.SetEventIngestor(ingestor)
	srv.SetDBSCVerifier(dbscVerifier)
	srv.SetAgentGovernor(agentGov)
	srv.SetRegFunnel(regFunnelMgr)
	srv.SetDeviceFP(deviceFPMgr)
	srv.SetSpaceGuard(spaceGuardMgr)
	if resolvedReadyzCheckRedis && redisClient != nil {
		srv.SetReadyCheck(redisClient.Ping)
		logger.Info("readyz redis connectivity check enabled")
	}
	srv.AddMetricsSource(coord.PrometheusMetrics)
	if redisFP != nil {
		srv.AddMetricsSource(redisFP.PrometheusMetrics)
	}
	if redisDecisionStore != nil {
		srv.AddMetricsSource(redisDecisionStore.PrometheusMetrics)
	}
	if auditStore != nil {
		srv.AddMetricsSource(auditStore.PrometheusMetrics)
	}

	var adminHTTPSrv *http.Server
	if resolvedAdminAddr != "" {
		adminSrv, err := server.NewAdminServer(svc.Router(), resolvedAdminToken, logger)
		if err != nil {
			logger.Error("init admin server failed", "err", err)
			os.Exit(1)
		}
		adminSrv.SetDegradeCoordinator(coord)
		if policyRoutingStore != nil {
			adminSrv.SetPolicyRoutingStore(policyRoutingStore)
		}
		srv.AddMetricsSource(adminSrv.PrometheusMetrics)
		adminHTTPSrv = &http.Server{
			Addr:              resolvedAdminAddr,
			Handler:           adminSrv.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
		}
	}

	resolvedSSFSecret := resolveFlagOrEnv(*ssfSecret, "SSF_HMAC_SECRET")
	resolvedJWKSURL := resolveFlagOrEnv(*ssfJWKSURL, "SSF_JWKS_URL")
	resolvedJWKSFile := resolveFlagOrEnv(*ssfJWKSFile, "SSF_JWKS_FILE")
	resolvedEventBusJSONL := resolveFlagOrEnv(*ssfEventBusJSONL, "SSF_EVENTBUS_JSONL")

	var ssfEventBus *ssf.AsyncEventBusSink
	var jsonlPub *jsonlEventPublisher
	if resolvedSSFSecret != "" || resolvedJWKSURL != "" || resolvedJWKSFile != "" {
		var verifier ssf.TokenVerifier
		var verifierMode string
		if resolvedJWKSURL != "" || resolvedJWKSFile != "" {
			jwksProv, err := jwks.NewProvider(jwks.Config{
				URL:        resolvedJWKSURL,
				StaticFile: resolvedJWKSFile,
				CacheTTL:   resolvedJWKSCacheTTL,
			})
			if err != nil {
				logger.Error("init ssf jwks provider failed", "err", err)
				os.Exit(1)
			}
			verifier = ssf.AsymmetricVerifier{Keys: jwksProv}
			verifierMode = "jwks"
			srv.AddMetricsSource(jwksProv.PrometheusMetrics)
		} else {
			verifier = ssf.HS256Verifier{Secret: []byte(resolvedSSFSecret)}
			verifierMode = "hs256"
		}

		var pub ssf.EventPublisher = &loggingEventPublisher{logger: logger}
		if resolvedEventBusJSONL != "" {
			jsonlPub, err = newJSONLEventPublisher(resolvedEventBusJSONL)
			if err != nil {
				logger.Error("init ssf eventbus jsonl publisher failed", "path", resolvedEventBusJSONL, "err", err)
				os.Exit(1)
			}
			pub = jsonlPub
		}
		ssfEventBus = ssf.NewAsyncEventBusSink(pub, 1024)
		srv.AddMetricsSource(ssfEventBus.PrometheusMetrics)

		signalSink := &ssf.SignalStoreSink{
			Store:       ssfSignals,
			TTLSec:      int64(resolvedSSFSignalTTL.Seconds()),
			Invalidator: ssfInvalidator,
		}
		multiSink := ssf.MultiActionSink{
			&loggingActionSink{
				mem:    ssf.NewMemoryActionSink(),
				logger: logger,
			},
			signalSink,
			ssfEventBus,
		}

		var issuers []string
		for _, part := range strings.Split(*ssfIssuers, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				issuers = append(issuers, trimmed)
			}
		}
		rx := ssf.NewReceiver(ssf.Config{
			AllowedIssuers:   issuers,
			ExpectedAudience: *ssfAudience,
			Verifier:         verifier,
			Sink:             multiSink,
			ReplayStore:      ssfReplayStore,
		})
		srv.SetSSFReceiver(rx)
		logger.Info("ssf receiver enabled",
			"mode", verifierMode,
			"issuers", issuers,
			"audience", *ssfAudience,
			"signal_ttl", resolvedSSFSignalTTL.String(),
		)
	}

	syncCtx, cancelSync := context.WithCancel(context.Background())
	defer cancelSync()
	if leaseSyncer != nil {
		logger.Info("distributed degrade lease sync enabled",
			"replica_id", resolvedReplicaID,
			"sync_interval", resolvedSyncInterval.String(),
			"lease_ttl", resolvedLeaseTTL.String(),
		)
		go func() {
			coord.SyncOnce(syncCtx)
			ticker := time.NewTicker(resolvedSyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-syncCtx.Done():
					return
				case <-ticker.C:
					coord.SyncOnce(syncCtx)
				}
			}
		}()
	}
	if policyRoutingStore != nil {
		logger.Info("distributed policy routing sync enabled",
			"sync_interval", resolvedPolicySyncInterval.String(),
		)
		go func() {
			ticker := time.NewTicker(resolvedPolicySyncInterval)
			defer ticker.Stop()
			for {
				select {
				case <-syncCtx.Done():
					return
				case <-ticker.C:
					syncPolicyRoutingOnce(syncCtx, svc.Router(), policyRoutingStore, logger)
				}
			}
		}()
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			reloadTS := time.Now().UTC().Format(time.RFC3339)
			newSpecs, err := engine.LoadRulesFromDir(*rulesDir)
			if err != nil {
				svc.Router().RecordReload(false)
				logger.Error("hot-reload read failed, keeping previous snapshot", "err", err)
				continue
			}
			newRS, err := compiler.CompileAll(reloadTS, newSpecs)
			if err != nil {
				svc.Router().RecordReload(false)
				logger.Error("hot-reload gate rejected, keeping previous snapshot", "err", err)
				continue
			}

			var newCandRS *engine.RuleSet
			if candDir != "" {
				newCandSpecs, err := engine.LoadRulesFromDir(candDir)
				if err != nil {
					svc.Router().RecordReload(false)
					logger.Error("hot-reload candidate read failed, keeping previous snapshot", "err", err)
					continue
				}
				newCandRS, err = compiler.CompileAll(candVer+"@"+reloadTS, newCandSpecs)
				if err != nil {
					svc.Router().RecordReload(false)
					logger.Error("hot-reload candidate gate rejected, keeping previous snapshot", "err", err)
					continue
				}
			}

			cur := svc.Router().Snapshot()
			newSnap := &engine.PolicySnapshot{
				Primary:           newRS,
				Candidate:         newCandRS,
				Mode:              cur.Mode,
				CanaryBasisPoints: cur.CanaryBasisPoints,
				ShadowNonCanary:   cur.ShadowNonCanary,
			}
			if err := svc.Router().Swap(newSnap); err != nil {
				svc.Router().RecordReload(false)
				logger.Error("hot-reload swap failed, keeping previous snapshot", "err", err)
				continue
			}
			svc.Router().RecordReload(true)
			logger.Info("hot-reload succeeded", "version", newRS.Version, "count", len(newRS.Rules))
		}
	}()

	go func() {
		logger.Info("risk-service listening", "addr", *addr)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			logger.Error("server error", "err", err)
			os.Exit(1)
		}
	}()

	if adminHTTPSrv != nil {
		go func() {
			logger.Info("risk-service admin control plane listening", "addr", resolvedAdminAddr)
			if err := adminHTTPSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
				logger.Error("admin server error", "err", err)
				os.Exit(1)
			}
		}()
	}

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down gracefully")
	cancelSync()
	srv.SetReady(false)
	if resolvedShutdownDrainDelay > 0 {
		logger.Info("readiness flipped to unready, draining endpoints", "drain_delay", resolvedShutdownDrainDelay.String())
		time.Sleep(resolvedShutdownDrainDelay)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if adminHTTPSrv != nil {
		if err := adminHTTPSrv.Shutdown(ctx); err != nil {
			logger.Error("admin graceful shutdown error", "err", err)
		}
	}
	if err := httpSrv.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown error", "err", err)
	}
	if ssfEventBus != nil {
		if err := ssfEventBus.Close(ctx); err != nil {
			logger.Error("ssf eventbus close error", "err", err)
		}
	}
	if jsonlPub != nil {
		if err := jsonlPub.Close(); err != nil {
			logger.Error("ssf eventbus jsonl close error", "err", err)
		}
	}
	if auditStore != nil {
		if err := auditStore.Close(ctx); err != nil {
			logger.Error("audit store close error", "err", err)
		}
	}
	if redisClient != nil {
		if err := redisClient.Close(); err != nil {
			logger.Error("redis client close error", "err", err)
		}
	}
}

func syncPolicyRoutingOnce(ctx context.Context, router *engine.PolicyRouter, store engine.PolicyRoutingStore, logger *slog.Logger) {
	loadCtx, cancel := context.WithTimeout(ctx, 500*time.Millisecond)
	defer cancel()
	state, ok, err := store.Load(loadCtx)
	if err != nil {
		logger.Warn("policy routing sync load failed", "err", err)
		return
	}
	if !ok {
		return
	}
	applied, err := router.ApplyRoutingState(state)
	if err != nil {
		logger.Warn("policy routing sync apply failed", "mode", state.Mode, "revision", state.Revision, "err", err)
		return
	}
	if applied {
		logger.Info("policy routing synced from redis", "mode", state.Mode, "canary_bp", state.CanaryBasisPoints, "revision", state.Revision)
	}
}
