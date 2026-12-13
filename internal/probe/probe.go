package probe

import (
	"encoding/json"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

type EndpointSpec struct {
	Method      string   `json:"method"`
	Path        string   `json:"path"`
	PathParams  []string `json:"pathParams"`
	SourceFile  string   `json:"sourceFile"`
	Line        int      `json:"line"`
	HighRisk    bool     `json:"highRisk"`
}

type CaseType string

const (
	CaseCrossTenant   CaseType = "CROSS_TENANT"
	CaseNonExistent   CaseType = "NON_EXISTENT"
	CaseListLeak      CaseType = "LIST_LEAK"
	CaseSensitiveOp   CaseType = "SENSITIVE_OP"
)

type Verdict string

const (
	VerdictPass          Verdict = "PASS"
	VerdictVulnerable    Verdict = "VULNERABLE"
	VerdictExistenceLeak Verdict = "EXISTENCE_LEAK"
	VerdictInconclusive  Verdict = "INCONCLUSIVE"
)

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

type CaseResult struct {
	Endpoint    string   `json:"endpoint"`
	CaseType    CaseType `json:"caseType"`
	Severity    Severity `json:"severity"`
	Verdict     Verdict  `json:"verdict"`
	StatusCode  int      `json:"statusCode"`
	Fingerprint string   `json:"fingerprint"`
	Detail      string   `json:"detail"`
}

type Report struct {
	EndpointsFound int            `json:"endpointsFound"`
	Uncovered      []EndpointSpec `json:"uncovered"`
	Results        []CaseResult   `json:"results"`
}

func (r Report) HasHighOrCritical() bool {
	for _, res := range r.Results {
		if res.Verdict == VerdictVulnerable || res.Verdict == VerdictExistenceLeak {
			if res.Severity == SeverityHigh || res.Severity == SeverityCritical {
				return true
			}
		}
	}
	return false
}

func (r Report) RenderMarkdown() string {
	var pass, vuln, leak, inc int
	for _, res := range r.Results {
		switch res.Verdict {
		case VerdictPass:
			pass++
		case VerdictVulnerable:
			vuln++
		case VerdictExistenceLeak:
			leak++
		case VerdictInconclusive:
			inc++
		}
	}
	status := "通过"
	if r.HasHighOrCritical() {
		status = "不通过"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "扫描到资源类接口 %d 个，未覆盖接口 %d 个\n", r.EndpointsFound, len(r.Uncovered))
	fmt.Fprintf(&b, "用例 %d 条（PASS %d / VULNERABLE %d / EXISTENCE_LEAK %d / INCONCLUSIVE %d），结论：%s\n\n",
		len(r.Results), pass, vuln, leak, inc, status)
	b.WriteString("| 级别 | 判定 | 类型 | 接口 | 状态 | 说明 |\n")
	b.WriteString("|---|---|---|---|---|---|\n")
	for _, res := range r.Results {
		if res.Verdict != VerdictPass {
			fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s |\n",
				res.Severity, res.Verdict, res.CaseType, res.Endpoint, res.StatusCode, res.Detail)
		}
	}
	return b.String()
}

type Config struct {
	SrcDir      string
	BaseURL     string
	TokenA      string
	TokenB      string
	Resources   map[string][2]string
	OtherMarker string
	ReportDir   string
}

var (
	pathParamRe   = regexp.MustCompile(`\{([a-zA-Z0-9_]+)\}`)
	springMapRe   = regexp.MustCompile(`@(Get|Post|Put|Delete|Patch)Mapping\s*\(\s*(?:value\s*=\s*)?"([^"]+)"`)
	digitsRe      = regexp.MustCompile(`\d+`)
)

// ScanSource scans both Go net/http HandleFunc AST routes (resolving string constants)
// and Java Spring @*Mapping annotations.
func ScanSource(dir string) ([]EndpointSpec, error) {
	var out []EndpointSpec
	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		switch filepath.Ext(path) {
		case ".go":
			eps, err := scanGoAST(path)
			if err == nil {
				out = append(out, eps...)
			}
		case ".java":
			eps, err := scanSpringJava(path)
			if err == nil {
				out = append(out, eps...)
			}
		}
		return nil
	})
	return out, err
}

func scanGoAST(file string) ([]EndpointSpec, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, file, nil, 0)
	if err != nil {
		return nil, err
	}
	// Resolve package-level string constants (solves dynamic path concatenation!)
	consts := map[string]string{}
	for _, decl := range f.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, sp := range gd.Specs {
			vs, ok := sp.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i < len(vs.Values) {
					if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
						if u, err := strconv.Unquote(bl.Value); err == nil {
							consts[name.Name] = u
						}
					}
				}
			}
		}
	}

	var out []EndpointSpec
	ast.Inspect(f, func(n ast.Node) bool {
		ce, ok := n.(*ast.CallExpr)
		if !ok || len(ce.Args) < 1 {
			return true
		}
		sel, ok := ce.Fun.(*ast.SelectorExpr)
		if !ok || (sel.Sel.Name != "HandleFunc" && sel.Sel.Name != "Handle") {
			return true
		}
		pattern := evalStringExpr(ce.Args[0], consts)
		if pattern == "" {
			return true
		}
		method := "GET"
		route := pattern
		if parts := strings.SplitN(pattern, " ", 2); len(parts) == 2 {
			method = strings.ToUpper(parts[0])
			route = strings.TrimSpace(parts[1])
		}
		if !strings.HasPrefix(route, "/api/") && !strings.HasPrefix(route, "/v1/") {
			return true
		}
		pos := fset.Position(ce.Pos())
		out = append(out, buildEndpointSpec(method, route, file, pos.Line))
		return true
	})
	return out, nil
}

func evalStringExpr(e ast.Expr, consts map[string]string) string {
	switch x := e.(type) {
	case *ast.BasicLit:
		if x.Kind == token.STRING {
			u, _ := strconv.Unquote(x.Value)
			return u
		}
	case *ast.Ident:
		return consts[x.Name]
	case *ast.BinaryExpr:
		if x.Op == token.ADD {
			return evalStringExpr(x.X, consts) + evalStringExpr(x.Y, consts)
		}
	}
	return ""
}

func scanSpringJava(file string) ([]EndpointSpec, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	lines := strings.Split(string(raw), "\n")
	var out []EndpointSpec
	for i, line := range lines {
		if m := springMapRe.FindStringSubmatch(line); len(m) == 3 {
			out = append(out, buildEndpointSpec(strings.ToUpper(m[1]), m[2], file, i+1))
		}
	}
	return out, nil
}

func buildEndpointSpec(method, path, file string, line int) EndpointSpec {
	var params []string
	for _, m := range pathParamRe.FindAllStringSubmatch(path, -1) {
		params = append(params, m[1])
	}
	lower := strings.ToLower(path)
	highRisk := strings.Contains(lower, "export") || strings.Contains(lower, "batch") || strings.Contains(lower, "share")
	return EndpointSpec{
		Method:     method,
		Path:       path,
		PathParams: params,
		SourceFile: file,
		Line:       line,
		HighRisk:   highRisk,
	}
}

func Run(cfg Config) (Report, error) {
	eps, err := ScanSource(cfg.SrcDir)
	if err != nil {
		return Report{}, err
	}
	return runAgainstEndpoints(cfg, eps)
}

func runAgainstEndpoints(cfg Config, eps []EndpointSpec) (Report, error) {
	client := &http.Client{Timeout: 5 * time.Second}
	rep := Report{EndpointsFound: len(eps)}

	for _, ep := range eps {
		if len(ep.PathParams) == 0 {
			// Collection / list endpoint: check list leak
			code, body, err := doReq(client, ep.Method, cfg.BaseURL+ep.Path, cfg.TokenA)
			sev := SeverityHigh
			if ep.HighRisk {
				sev = SeverityCritical
			}
			res := CaseResult{
				Endpoint:    ep.Method + " " + ep.Path,
				CaseType:    CaseListLeak,
				Severity:    sev,
				StatusCode:  code,
				Fingerprint: normalizeFingerprint(code, body),
			}
			if err != nil || code == 401 || code >= 500 {
				res.Verdict = VerdictInconclusive
				res.Detail = "请求失败或状态异常（不视为通过）"
			} else if code >= 200 && code < 300 && cfg.OtherMarker != "" && strings.Contains(body, cfg.OtherMarker) {
				res.Verdict = VerdictVulnerable
				res.Detail = "列表响应包含他租户标记: " + cfg.OtherMarker
			} else {
				res.Verdict = VerdictPass
			}
			rep.Results = append(rep.Results, res)
			continue
		}

		// Verify all path params have seeds
		missingSeed := false
		for _, p := range ep.PathParams {
			if _, ok := cfg.Resources[p]; !ok {
				missingSeed = true
				break
			}
		}
		if missingSeed {
			rep.Uncovered = append(rep.Uncovered, ep)
			continue
		}

		// Cross-tenant probe: Tenant A accesses Tenant B's resource
		pathB := ep.Path
		pathMissing := ep.Path
		for _, p := range ep.PathParams {
			pair := cfg.Resources[p]
			pathB = strings.ReplaceAll(pathB, "{"+p+"}", pair[1])
			pathMissing = strings.ReplaceAll(pathMissing, "{"+p+"}", "nonexistent_999999")
		}

		codeB, bodyB, errB := doReq(client, ep.Method, cfg.BaseURL+pathB, cfg.TokenA)
		codeM, bodyM, errM := doReq(client, ep.Method, cfg.BaseURL+pathMissing, cfg.TokenA)

		fpB := normalizeFingerprint(codeB, bodyB)
		fpM := normalizeFingerprint(codeM, bodyM)
		sev := SeverityHigh
		if ep.HighRisk {
			sev = SeverityCritical
		}

		res := CaseResult{
			Endpoint:    ep.Method + " " + ep.Path,
			CaseType:    CaseCrossTenant,
			Severity:    sev,
			StatusCode:  codeB,
			Fingerprint: fpB,
		}
		switch {
		case errB != nil || errM != nil || codeB == 401 || codeB >= 500:
			res.Verdict = VerdictInconclusive
			res.Detail = "探测异常或 401/5xx"
		case codeB >= 200 && codeB < 300:
			res.Verdict = VerdictVulnerable
			res.Detail = "跨租户访问返回 2xx"
		case (codeB == 403 || codeB == 404) && fpB != fpM:
			res.Verdict = VerdictExistenceLeak
			res.Detail = fmt.Sprintf("存在性泄露：无权响应(%s) 与 不存在响应(%s) 可区分", fpB, fpM)
		case codeB == 403 || codeB == 404:
			res.Verdict = VerdictPass
		default:
			res.Verdict = VerdictInconclusive
			res.Detail = fmt.Sprintf("未预期状态码 %d", codeB)
		}
		rep.Results = append(rep.Results, res)
	}

	if cfg.ReportDir != "" {
		_ = os.MkdirAll(cfg.ReportDir, 0o755)
		_ = os.WriteFile(filepath.Join(cfg.ReportDir, "report.md"), []byte(rep.RenderMarkdown()), 0o644)
		rawJSON, _ := json.MarshalIndent(rep, "", "  ")
		_ = os.WriteFile(filepath.Join(cfg.ReportDir, "report.json"), rawJSON, 0o644)
	}
	return rep, nil
}

func doReq(c *http.Client, method, url, token string) (int, string, error) {
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := c.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
	return resp.StatusCode, string(b), nil
}

func normalizeFingerprint(status int, body string) string {
	clean := digitsRe.ReplaceAllString(strings.TrimSpace(body), "<N>")
	if len(clean) > 120 {
		clean = clean[:120]
	}
	return fmt.Sprintf("%d:%s", status, clean)
}

// RunDemo launches an in-process mock target with 3 planted defects and 2 secure endpoints,
// matching the original chinwe/risk-platform --demo contract.
func RunDemo(reportDir string) (Report, error) {
	mux := http.NewServeMux()
	// Defect 1: Detail endpoint checks ID only, missing tenant check -> 200 cross-tenant IDOR
	mux.HandleFunc("GET /api/cameras/{cameraId}", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("cameraId")
		if id == "cam_A1" || id == "cam_B1" {
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprintf(w, `{"id":%q,"owner":"t_B"}`, id)
			return
		}
		http.NotFound(w, r)
	})
	// Defect 2: List endpoint missing tenant scope filter -> leaks t_B data
	mux.HandleFunc("GET /api/cameras", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`[{"id":"cam_A1","tenant":"t_A"},{"id":"cam_B1","tenant":"t_B"}]`))
	})
	// Defect 3: Existence leak (403 for existing foreign org vs 404 for nonexistent)
	mux.HandleFunc("GET /api/orgs/{orgId}/channels", func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("orgId")
		if id == "org_B1" {
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})
	// Secure endpoint 1: uniform 404 for both unauthorized and nonexistent
	mux.HandleFunc("GET /api/tenants/{tenantId}/cameras", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("tenantId") == "t_A" && r.Header.Get("Authorization") == "Bearer token_A" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`[{"id":"cam_A1"}]`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})
	// Secure endpoint 2: export protected with uniform 404
	mux.HandleFunc("POST /api/exports/{exportId}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("exportId") == "exp_A1" && r.Header.Get("Authorization") == "Bearer token_A" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`{"error":"not_found"}`))
	})

	ts := httptest.NewServer(mux)
	defer ts.Close()

	eps := []EndpointSpec{
		buildEndpointSpec("GET", "/api/cameras/{cameraId}", "demo", 1),
		buildEndpointSpec("GET", "/api/cameras", "demo", 2),
		buildEndpointSpec("GET", "/api/orgs/{orgId}/channels", "demo", 3),
		buildEndpointSpec("GET", "/api/tenants/{tenantId}/cameras", "demo", 4),
		buildEndpointSpec("POST", "/api/exports/{exportId}", "demo", 5),
	}

	return runAgainstEndpoints(Config{
		BaseURL: ts.URL,
		TokenA:  "token_A",
		TokenB:  "token_B",
		Resources: map[string][2]string{
			"cameraId": {"cam_A1", "cam_B1"},
			"orgId":    {"org_A1", "org_B1"},
			"tenantId": {"t_A", "t_B"},
			"exportId": {"exp_A1", "exp_B1"},
		},
		OtherMarker: "t_B",
		ReportDir:   reportDir,
	}, eps)
}
