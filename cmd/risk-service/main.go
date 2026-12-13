package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/chinwe/risk-platform/internal/degrade"
	"github.com/chinwe/risk-platform/internal/engine"
	"github.com/chinwe/risk-platform/internal/server"
	"github.com/chinwe/risk-platform/internal/service"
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

func main() {
	addr := flag.String("addr", ":8080", "HTTP listen address")
	rulesDir := flag.String("rules-dir", "./configs/rules", "Directory containing rule YAML files")
	version := flag.String("rule-version", "v1.0.0", "Initial ruleset version")
	ssfSecret := flag.String("ssf-hmac-secret", "", "HS256 secret for POST /v1/signals/ssf (falls back to SSF_HMAC_SECRET)")
	ssfIssuers := flag.String("ssf-issuers", "", "Comma-separated allowed SSF SET issuers")
	ssfAudience := flag.String("ssf-audience", "https://risk-service.local/v1/signals/ssf", "Expected SSF SET audience")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(logger)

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

	// Startup fail-fast: any rule gate violation prevents the pod from starting.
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

	eng := engine.NewRuleEngine(ruleSet, sandbox, nil)
	sm := degrade.NewStateMachine(degrade.StandardPolicy())
	svc := service.NewRiskDecideService(eng, service.StaticFeatureProvider{}, sm, service.NewMemoryDecisionStore())
	srv := server.NewHTTPServer(svc)

	secret := strings.TrimSpace(*ssfSecret)
	if secret == "" {
		secret = strings.TrimSpace(os.Getenv("SSF_HMAC_SECRET"))
	}
	if secret != "" {
		var issuers []string
		for _, part := range strings.Split(*ssfIssuers, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				issuers = append(issuers, trimmed)
			}
		}
		rx := ssf.NewReceiver(ssf.Config{
			AllowedIssuers:   issuers,
			ExpectedAudience: *ssfAudience,
			Verifier:         ssf.HS256Verifier{Secret: []byte(secret)},
			Sink: &loggingActionSink{
				mem:    ssf.NewMemoryActionSink(),
				logger: logger,
			},
		})
		srv.SetSSFReceiver(rx)
		logger.Info("ssf receiver enabled", "issuers", issuers, "audience", *ssfAudience)
	}

	httpSrv := &http.Server{
		Addr:              *addr,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}

	// SIGHUP lock-free rule hot-reload (fail-safe: keeps previous RuleSet on gate failure)
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	go func() {
		for range sighup {
			newSpecs, err := engine.LoadRulesFromDir(*rulesDir)
			if err != nil {
				logger.Error("hot-reload read failed, keeping previous ruleset", "err", err)
				continue
			}
			newRS, err := compiler.CompileAll(time.Now().UTC().Format(time.RFC3339), newSpecs)
			if err != nil {
				logger.Error("hot-reload gate rejected, keeping previous ruleset", "err", err)
				continue
			}
			eng.SwapRuleSet(newRS)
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

	// Graceful shutdown for Kubernetes SIGTERM
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGINT, syscall.SIGTERM)
	<-stop

	logger.Info("shutting down gracefully")
	srv.SetReady(false)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := httpSrv.Shutdown(ctx); err != nil {
		logger.Error("graceful shutdown error", "err", err)
	}
}
