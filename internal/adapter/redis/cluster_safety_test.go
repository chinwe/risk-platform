package redis

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/chinwe/risk-platform/internal/feature"
)

// extractHashTag returns the Redis Cluster hash tag ({...}) for a key, if present and non-empty.
func extractHashTag(key string) string {
	start := strings.IndexByte(key, '{')
	if start < 0 {
		return ""
	}
	end := strings.IndexByte(key[start+1:], '}')
	if end <= 0 {
		return ""
	}
	return key[start+1 : start+1+end]
}

func TestRedisClusterNoUndeclaredLuaKeyConstruction(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("readdir: %v", err)
	}

	// Matches redis.call('CMD', <first-arg-with-..>) or dynamic key var built with prefix ..
	redisCallKeyConcatRe := regexp.MustCompile(`redis\.call\(\s*['"][A-Za-z]+['"]\s*,\s*[^,\n)]*\.\.`)
	prefixConcatRe := regexp.MustCompile(`(?i)(prefix|idxkey)\s*=\s*[^\n]*\.\.`)

	fset := token.NewFileSet()
	for _, entry := range entries {
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(".", name)
		file, err := parser.ParseFile(fset, path, nil, 0)
		if err != nil {
			t.Fatalf("parse %s: %v", name, err)
		}
		ast.Inspect(file, func(n ast.Node) bool {
			vs, ok := n.(*ast.ValueSpec)
			if !ok {
				return true
			}
			for i, ident := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					continue
				}
				if !strings.Contains(val, "redis.call") && !strings.HasSuffix(ident.Name, "Lua") {
					continue
				}
				if redisCallKeyConcatRe.MatchString(val) {
					t.Errorf("%s:%s constructs a Redis key dynamically with '..' inside redis.call", name, ident.Name)
				}
				if prefixConcatRe.MatchString(val) {
					t.Errorf("%s:%s constructs an undeclared Redis key variable with '..'", name, ident.Name)
				}
			}
			return true
		})
	}
}

func TestRedisClusterMultiKeyHashTagsMatch(t *testing.T) {
	t.Run("AgentHITL", func(t *testing.T) {
		k1 := AgentHITLKey("tenantA", "hitl_123")
		k2 := AgentHITLIndexKey("tenantA", "agent_1", "delete_nvr", "sha256:abc")
		t1, t2 := extractHashTag(k1), extractHashTag(k2)
		if t1 == "" || t1 != t2 {
			t.Fatalf("AgentHITL keys must share non-empty hash tag: k1=%q (%q) k2=%q (%q)", k1, t1, k2, t2)
		}
	})

	t.Run("SpaceGrant", func(t *testing.T) {
		k1 := SpaceGrantKey("cust_1", "grant_abc")
		k2 := SpaceGrantIndexKey("cust_1", "sp_1", "pro_op_1")
		t1, t2 := extractHashTag(k1), extractHashTag(k2)
		if t1 == "" || t1 != t2 {
			t.Fatalf("SpaceGrant keys must share non-empty hash tag: k1=%q (%q) k2=%q (%q)", k1, t1, k2, t2)
		}
	})

	t.Run("HLLBuckets", func(t *testing.T) {
		spec, ok := feature.LookupHLLSpec("video.live_view")
		if !ok {
			t.Fatalf("expected video.live_view HLL spec")
		}
		keys := feature.HLLBucketKeys("cust_1", "pro_op_1", spec.FeatureKey, spec, 1700000000)
		if len(keys) < 2 {
			t.Fatalf("expected multiple HLL bucket keys, got %d", len(keys))
		}
		firstTag := extractHashTag(keys[0])
		if firstTag == "" {
			t.Fatalf("expected non-empty hash tag on HLL key %q", keys[0])
		}
		for _, k := range keys[1:] {
			if tag := extractHashTag(k); tag != firstTag {
				t.Fatalf("HLL key %q tag %q != %q", k, tag, firstTag)
			}
		}
	})

	t.Run("DecisionKeys", func(t *testing.T) {
		k1 := DecisionRecordKey("dec_1000_pod-a_1")
		if tag := extractHashTag(k1); tag != "dec_1000_pod-a_1" {
			t.Fatalf("expected hash tag on DecisionRecordKey %q, got %q", k1, tag)
		}
		k2 := DecisionIdempKey("t_A", "idem-1")
		if tag := extractHashTag(k2); tag != "t_A" {
			t.Fatalf("expected tenant hash tag on DecisionIdempKey %q, got %q", k2, tag)
		}
	})
}
