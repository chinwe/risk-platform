package engine

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/chinwe/risk-platform/internal/catalog"
	"github.com/chinwe/risk-platform/internal/model"
	"github.com/google/cel-go/common/ast"
)

type CompileProblem struct {
	Code   string
	RuleID string
	Detail string
}

func (p CompileProblem) String() string {
	return fmt.Sprintf("[%s] %s: %s", p.Code, p.RuleID, p.Detail)
}

type RuleCompileError struct {
	Problems []CompileProblem
}

func (e *RuleCompileError) Error() string {
	lines := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		lines[i] = p.String()
	}
	return "rule compile failed:\n  " + strings.Join(lines, "\n  ")
}

func (e *RuleCompileError) HasCode(code string) bool {
	for _, p := range e.Problems {
		if p.Code == code {
			return true
		}
	}
	return false
}

type CompiledRule struct {
	Spec   RuleSpec
	Expr   *CompiledExpr
	Filter *CompiledExpr
}

type RuleSet struct {
	Version string
	Rules   []*CompiledRule
}

var (
	uidLiteralRe       = regexp.MustCompile(`'u_\d{3,}'|"u_\d{3,}"`)
	phoneLiteralRe     = regexp.MustCompile(`(?:^|[^0-9])1[3-9]\d{9}(?:$|[^0-9])`)
	ipv4LiteralRe      = regexp.MustCompile(`(?:^|[^\d.])(?:\d{1,3}\.){3}\d{1,3}(?:$|[^\d.])`)
	snLiteralRe        = regexp.MustCompile(`'[A-Z0-9]{12,}'`)
	nestedQuantifierRe = regexp.MustCompile(`\([^()]{0,80}[+*]\)\s*[+*{]`)
	seqBypassRe        = regexp.MustCompile(`\bseq\.[a-zA-Z_]`)

	allowedStatuses = map[string]bool{
		"draft": true, "shadow": true, "gray": true,
		"active": true, "suspended": true, "deprecated": true,
	}
	allowedActionTypes = map[string]bool{
		"challenge": true, "suspend_action": true, "alert": true, "notify": true,
		"create_ticket": true, "revoke_ticket": true, "freeze_account": true,
		"force_logout": true, "require_mfa": true, "rate_limit": true,
		"block_ip": true, "quarantine_device": true, "require_approval": true,
	}
	faceChallengeTypes = map[string]bool{
		"face": true, "liveness": true, "biometric_face": true, "face_recognition": true,
	}
	nonBiometricAlternatives = map[string]bool{
		"passkey": true, "totp": true, "sms_otp": true, "email_otp": true,
		"hardware_key": true, "manual_review": true, "slider_captcha": true,
	}
	exprExtraVars = map[string]bool{
		"payload": true, "context": true, "sid": true, "tenant": true,
		"__sid__": true, "__rule_id__": true, "__now__": true,
	}
	filterAllowedVars = map[string]bool{
		"payload": true, "context": true,
		"__sid__": true, "__rule_id__": true, "__now__": true,
	}
)

type RuleCompiler struct {
	sandbox     *SafeExpressions
	zeroSandbox *SafeExpressions // zero-jitter sandbox for deterministic compile-time boundary tests
}

func NewRuleCompiler(sandbox *SafeExpressions) (*RuleCompiler, error) {
	z, _ := NewStableJitter(0)
	zs, err := NewSafeExpressions(z)
	if err != nil {
		return nil, err
	}
	return &RuleCompiler{sandbox: sandbox, zeroSandbox: zs}, nil
}

func (c *RuleCompiler) CompileAll(version string, specs []RuleSpec) (*RuleSet, error) {
	var compiled []*CompiledRule
	var allProblems []CompileProblem

	for _, spec := range specs {
		cr, err := c.Compile(spec)
		if err != nil {
			if rce, ok := err.(*RuleCompileError); ok {
				allProblems = append(allProblems, rce.Problems...)
			} else {
				allProblems = append(allProblems, CompileProblem{Code: "E_SCHEMA", RuleID: spec.ID, Detail: err.Error()})
			}
			continue
		}
		compiled = append(compiled, cr)
	}
	if len(allProblems) > 0 {
		return nil, &RuleCompileError{Problems: allProblems}
	}

	sort.Slice(compiled, func(i, j int) bool {
		if compiled[i].Spec.Priority != compiled[j].Spec.Priority {
			return compiled[i].Spec.Priority > compiled[j].Spec.Priority
		}
		return compiled[i].Spec.ID < compiled[j].Spec.ID
	})
	return &RuleSet{Version: version, Rules: compiled}, nil
}

func (c *RuleCompiler) Compile(s RuleSpec) (*CompiledRule, error) {
	var p []CompileProblem
	id := s.ID
	if strings.TrimSpace(id) == "" {
		id = "<no-id>"
		p = append(p, CompileProblem{Code: "E_SCHEMA", RuleID: id, Detail: "id 必填"})
	}
	if strings.TrimSpace(s.Name) == "" {
		p = append(p, CompileProblem{Code: "E_SCHEMA", RuleID: id, Detail: "name 必填"})
	}
	if !allowedStatuses[s.Status] {
		p = append(p, CompileProblem{Code: "E_STATUS_INVALID", RuleID: id, Detail: "status=" + s.Status + " 非法"})
	}
	if s.Priority < 0 || s.Priority > 999 {
		p = append(p, CompileProblem{Code: "E_PRIORITY_RANGE", RuleID: id, Detail: fmt.Sprintf("priority 必须 0-999，实际 %d", s.Priority)})
	}
	if s.Score < 0 || s.Score > 100 {
		p = append(p, CompileProblem{Code: "E_SCORE_RANGE", RuleID: id, Detail: fmt.Sprintf("score 必须 0-100，实际 %d", s.Score)})
	}
	if !s.Decision.Valid() {
		p = append(p, CompileProblem{Code: "E_SCHEMA", RuleID: id, Detail: "decision 必须是 PASS/CHALLENGE/REVIEW/REJECT"})
	}
	if strings.TrimSpace(s.When.Event) == "" {
		p = append(p, CompileProblem{Code: "E_SCHEMA", RuleID: id, Detail: "when.event 必填"})
	}
	if s.OnMissing != "" && s.OnMissing != "challenge" && s.OnMissing != "pass" {
		p = append(p, CompileProblem{Code: "E_ON_MISSING_INVALID", RuleID: id, Detail: "on_missing 只能是 challenge/pass"})
	}

	if len(s.Threats) == 0 {
		p = append(p, CompileProblem{Code: "E_THREAT_EMPTY", RuleID: id, Detail: "必须引用至少一个威胁编号"})
	}
	for _, t := range s.Threats {
		if !catalog.ThreatExists(t) {
			p = append(p, CompileProblem{Code: "E_THREAT_UNKNOWN", RuleID: id, Detail: "未知威胁编号: " + t})
		}
	}
	allowedVars := make(map[string]bool, len(s.Features)+len(exprExtraVars))
	for k := range exprExtraVars {
		allowedVars[k] = true
	}
	for _, f := range s.Features {
		allowedVars[f] = true
		if _, ok := catalog.FindFeature(f); !ok {
			p = append(p, CompileProblem{Code: "E_FEATURE_UNKNOWN", RuleID: id, Detail: "特征不在特征字典: " + f})
		} else if !catalog.IsFeatureActive(f) {
			p = append(p, CompileProblem{Code: "E_FEATURE_INACTIVE", RuleID: id, Detail: "特征非 ACTIVE 状态: " + f})
		}
	}
	if s.Decision == model.EffectReject && s.EvidenceRequired < 2 {
		p = append(p, CompileProblem{Code: "E_EVIDENCE_INSUFFICIENT", RuleID: id, Detail: "REJECT 需 evidence_required >= 2（C-09）"})
	}

	c.gateActions(s, id, &p)

	ce := c.gateExpr(s.Expr, "expr", id, &p, allowedVars, true)
	var cf *CompiledExpr
	if strings.TrimSpace(s.When.Filter) != "" {
		cf = c.gateExpr(s.When.Filter, "when.filter", id, &p, filterAllowedVars, false)
	}

	if s.Active() {
		kinds := map[string]bool{}
		for _, tc := range s.Tests {
			kinds[tc.Kind] = true
		}
		for _, reqKind := range []string{"hit", "miss", "boundary"} {
			if !kinds[reqKind] {
				p = append(p, CompileProblem{Code: "E_TESTS_INSUFFICIENT", RuleID: id, Detail: "active 规则缺少 " + reqKind + " 用例"})
			}
		}
	}

	if ce != nil && len(s.Tests) > 0 {
		zce, zerr := c.zeroSandbox.Compile(s.Expr)
		if zerr == nil {
			for _, tc := range s.Tests {
				vars := buildEvalVars(tc.Given, nil, nil, "compile-test", id, "t_test", 1700000000000)
				matched, err := c.zeroSandbox.EvalBool(zce, vars)
				if err != nil {
					p = append(p, CompileProblem{Code: "E_TESTS_INSUFFICIENT", RuleID: id, Detail: fmt.Sprintf("用例 %q 执行报错: %v", tc.Name, err)})
					continue
				}
				actual := model.EffectPass
				if matched {
					actual = s.Decision
				}
				if actual != tc.Expect {
					p = append(p, CompileProblem{Code: "E_TESTS_INSUFFICIENT", RuleID: id, Detail: fmt.Sprintf("用例 %q 期望 %s 实际 %s", tc.Name, tc.Expect, actual)})
				}
			}
		}
	}

	if len(p) > 0 {
		return nil, &RuleCompileError{Problems: p}
	}
	return &CompiledRule{Spec: s, Expr: ce, Filter: cf}, nil
}

func (c *RuleCompiler) gateActions(s RuleSpec, id string, p *[]CompileProblem) {
	if len(s.Action) == 0 {
		return
	}
	onlyAlert := true
	for _, act := range s.Action {
		if len(act) != 1 {
			*p = append(*p, CompileProblem{Code: "E_ACTION_SHAPE", RuleID: id, Detail: "每条 action 只能包含一个动作键"})
			continue
		}
		for k, v := range act {
			if !allowedActionTypes[k] {
				*p = append(*p, CompileProblem{Code: "E_ACTION_UNKNOWN", RuleID: id, Detail: "未知动作类型: " + k})
				continue
			}
			if k != "alert" && k != "notify" {
				onlyAlert = false
			}
			cfg, _ := v.(map[string]any)
			switch k {
			case "alert":
				if cfg == nil || cfg["dedup"] == nil || fmt.Sprint(cfg["dedup"]) == "" {
					*p = append(*p, CompileProblem{Code: "E_ALERT_NO_DEDUP", RuleID: id, Detail: "alert 必须配置 dedup 去重窗口"})
				}
			case "challenge":
				if cfg == nil || cfg["ttl"] == nil {
					*p = append(*p, CompileProblem{Code: "E_ACTION_NO_TTL", RuleID: id, Detail: "challenge 必须配置 ttl"})
				}
				if cfg != nil {
					cType := strings.ToLower(strings.TrimSpace(fmt.Sprint(cfg["type"])))
					if faceChallengeTypes[cType] && !hasNonBiometricAlternative(cfg["alternatives"]) {
						*p = append(*p, CompileProblem{
							Code:   "E_COMPLIANCE_FACE_SOLE_METHOD",
							RuleID: id,
							Detail: "人脸/活体核验不得作为唯一验证方式，alternatives 必须包含至少一种非生物替代方式",
						})
					}
				}
			case "suspend_action", "freeze_account", "block_ip", "rate_limit":
				if cfg == nil || (cfg["duration"] == nil && cfg["ttl"] == nil) {
					*p = append(*p, CompileProblem{Code: "E_ACTION_NO_EXPIRY", RuleID: id, Detail: k + " 必须配置 duration/ttl 过期时间"})
				}
			}
		}
	}
	if s.Decision == model.EffectReject && onlyAlert {
		*p = append(*p, CompileProblem{Code: "E_ACTION_ONLY_ALERT", RuleID: id, Detail: "decision=REJECT 不能只有 alert/notify 动作"})
	}
}

func hasNonBiometricAlternative(raw any) bool {
	switch list := raw.(type) {
	case []string:
		for _, item := range list {
			if nonBiometricAlternatives[strings.ToLower(strings.TrimSpace(item))] {
				return true
			}
		}
	case []any:
		for _, item := range list {
			if item == nil {
				continue
			}
			if nonBiometricAlternatives[strings.ToLower(strings.TrimSpace(fmt.Sprint(item)))] {
				return true
			}
		}
	}
	return false
}

func (c *RuleCompiler) gateExpr(raw, field, id string, p *[]CompileProblem, allowedVars map[string]bool, checkJitter bool) *CompiledExpr {
	if strings.TrimSpace(raw) == "" {
		*p = append(*p, CompileProblem{Code: "E_SCHEMA", RuleID: id, Detail: field + " 不能为空"})
		return nil
	}
	if len(raw) > 2000 {
		*p = append(*p, CompileProblem{Code: "E_ACTION_TOO_LONG", RuleID: id, Detail: field + " 长度超限"})
	}
	if uidLiteralRe.MatchString(raw) {
		*p = append(*p, CompileProblem{Code: "E_HARDCODED_UID", RuleID: id, Detail: field + " 禁止硬编码 uid"})
	}
	if phoneLiteralRe.MatchString(raw) || ipv4LiteralRe.MatchString(raw) || snLiteralRe.MatchString(raw) {
		*p = append(*p, CompileProblem{Code: "E_HARDCODED_LITERAL", RuleID: id, Detail: field + " 禁止硬编码手机号/IP/SN"})
	}
	if nestedQuantifierRe.MatchString(raw) {
		*p = append(*p, CompileProblem{Code: "E_REDOS_REGEX", RuleID: id, Detail: field + " 存在嵌套量词 ReDoS 风险"})
	}
	if seqBypassRe.MatchString(raw) {
		*p = append(*p, CompileProblem{Code: "E_FUNCTION_NOT_ALLOWED", RuleID: id, Detail: field + " 禁止调用 seq.*"})
	}

	compiled, err := c.sandbox.Compile(raw)
	if err != nil {
		msg := err.Error()
		code := "E_SYNTAX"
		if strings.Contains(msg, "undeclared reference to") {
			if strings.Contains(msg, "in container") && strings.Contains(msg, "(") {
				code = "E_FUNCTION_NOT_ALLOWED"
			} else {
				code = "E_VAR_UNDECLARED"
			}
		} else if strings.Contains(msg, "found no matching overload") {
			code = "E_FUNCTION_NOT_ALLOWED"
		}
		*p = append(*p, CompileProblem{Code: code, RuleID: id, Detail: field + ": " + msg})
		return nil
	}

	nativeAST := compiled.AST.NativeRep().Expr()
	ast.PreOrderVisit(nativeAST, ast.NewExprVisitor(func(e ast.Expr) {
		switch e.Kind() {
		case ast.IdentKind:
			name := e.AsIdent()
			if !allowedVars[name] {
				*p = append(*p, CompileProblem{Code: "E_VAR_UNDECLARED", RuleID: id, Detail: fmt.Sprintf("%s 引用了未在 features 中声明的变量 %q", field, name)})
			}
		case ast.CallKind:
			if !checkJitter {
				return
			}
			fn := e.AsCall().FunctionName()
			if fn == "_>_" || fn == "_>=_" || fn == "_<_" || fn == "_<=_" {
				for _, arg := range e.AsCall().Args() {
					if arg.Kind() == ast.IdentKind {
						if feat, ok := catalog.FindFeature(arg.AsIdent()); ok && feat.Type == catalog.TypeNumber {
							*p = append(*p, CompileProblem{
								Code:   "E_JITTER_BYPASS",
								RuleID: id,
								Detail: fmt.Sprintf("数值特征 %q 禁止使用裸比较 %s，请改用 jgt/jgte/jlt/jlte", arg.AsIdent(), fn),
							})
						}
					}
				}
			}
		}
	}))

	return compiled
}
