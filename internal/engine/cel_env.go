package engine

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"github.com/chinwe/risk-platform/internal/catalog"
	"github.com/google/cel-go/cel"
	"github.com/google/cel-go/common/types"
	"github.com/google/cel-go/common/types/ref"
)

// SafeExpressions wraps a hardened cel-go environment with whitelisted functions,
// linear-time RE2 regexes, and a strict runtime cost ceiling.
type SafeExpressions struct {
	env    *cel.Env
	jitter *StableJitter
}

type CompiledExpr struct {
	Raw     string
	CELText string
	AST     *cel.Ast
	Program cel.Program
}

func NewSafeExpressions(jitter *StableJitter) (*SafeExpressions, error) {
	if jitter == nil {
		jitter = StandardJitter()
	}

	opts := []cel.EnvOption{
		// Context variables
		cel.Variable("__sid__", cel.StringType),
		cel.Variable("__rule_id__", cel.StringType),
		cel.Variable("__now__", cel.IntType),
		cel.Variable("payload", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("context", cel.MapType(cel.StringType, cel.DynType)),
		cel.Variable("sid", cel.StringType),
		cel.Variable("tenant", cel.StringType),
		cel.Variable("tenant_tier", cel.StringType),

		// Jittered threshold comparisons (4-arg form after TranslateDSL injection)
		jitterFuncOpt("jgt", func(v, th float64) bool { return v > th }, jitter),
		jitterFuncOpt("jgte", func(v, th float64) bool { return v >= th }, jitter),
		jitterFuncOpt("jlt", func(v, th float64) bool { return v < th }, jitter),
		jitterFuncOpt("jlte", func(v, th float64) bool { return v <= th }, jitter),

		// Whitelisted math & utility functions
		cel.Function("max",
			cel.Overload("max_dyn_dyn", []*cel.Type{cel.DynType, cel.DynType}, cel.DoubleType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					a, ok1 := toFloat64(lhs)
					b, ok2 := toFloat64(rhs)
					if !ok1 || !ok2 {
						return types.NewErr("max requires numeric arguments")
					}
					return types.Double(math.Max(a, b))
				}),
			),
		),
		cel.Function("min",
			cel.Overload("min_dyn_dyn", []*cel.Type{cel.DynType, cel.DynType}, cel.DoubleType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					a, ok1 := toFloat64(lhs)
					b, ok2 := toFloat64(rhs)
					if !ok1 || !ok2 {
						return types.NewErr("min requires numeric arguments")
					}
					return types.Double(math.Min(a, b))
				}),
			),
		),
		cel.Function("abs",
			cel.Overload("abs_dyn", []*cel.Type{cel.DynType}, cel.DoubleType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					f, ok := toFloat64(v)
					if !ok {
						return types.NewErr("abs requires numeric argument")
					}
					return types.Double(math.Abs(f))
				}),
			),
		),
		cel.Function("ceil",
			cel.Overload("ceil_dyn", []*cel.Type{cel.DynType}, cel.DoubleType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					f, ok := toFloat64(v)
					if !ok {
						return types.NewErr("ceil requires numeric argument")
					}
					return types.Double(math.Ceil(f))
				}),
			),
		),
		cel.Function("floor",
			cel.Overload("floor_dyn", []*cel.Type{cel.DynType}, cel.DoubleType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					f, ok := toFloat64(v)
					if !ok {
						return types.NewErr("floor requires numeric argument")
					}
					return types.Double(math.Floor(f))
				}),
			),
		),
		cel.Function("round",
			cel.Overload("round_dyn", []*cel.Type{cel.DynType}, cel.DoubleType,
				cel.UnaryBinding(func(v ref.Val) ref.Val {
					f, ok := toFloat64(v)
					if !ok {
						return types.NewErr("round requires numeric argument")
					}
					return types.Double(math.Round(f))
				}),
			),
		),
		cel.Function("coalesce",
			cel.Overload("coalesce_dyn_dyn", []*cel.Type{cel.DynType, cel.DynType}, cel.DynType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					if lhs == nil || lhs == types.NullValue {
						return rhs
					}
					return lhs
				}),
			),
		),
		cel.Function("contains",
			cel.Overload("contains_str_str", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					return types.Bool(strings.Contains(string(lhs.(types.String)), string(rhs.(types.String))))
				}),
			),
		),
		cel.Function("re_matches",
			cel.Overload("re_matches_str_str", []*cel.Type{cel.StringType, cel.StringType}, cel.BoolType,
				cel.BinaryBinding(func(lhs, rhs ref.Val) ref.Val {
					re, err := regexp.Compile(string(rhs.(types.String)))
					if err != nil {
						return types.NewErr("invalid regex: %v", err)
					}
					return types.Bool(re.MatchString(string(lhs.(types.String))))
				}),
			),
		),
	}

	// Declare all catalog features as DynType so null-checks (`sms_verify_ratio != null`)
	// and mixed int/float arithmetic compile cleanly while RuleCompiler enforces active/declared gates.
	for k := range catalog.AllFeatures() {
		opts = append(opts, cel.Variable(k, cel.DynType))
	}

	env, err := cel.NewEnv(opts...)
	if err != nil {
		return nil, fmt.Errorf("create cel env: %w", err)
	}
	return &SafeExpressions{env: env, jitter: jitter}, nil
}

func jitterFuncOpt(name string, cmp func(val, effThreshold float64) bool, jitter *StableJitter) cel.EnvOption {
	return cel.Function(name,
		cel.Overload(name+"_4",
			[]*cel.Type{cel.DynType, cel.DynType, cel.StringType, cel.StringType},
			cel.BoolType,
			cel.FunctionBinding(func(args ...ref.Val) ref.Val {
				if args[0] == nil || args[0] == types.NullValue || args[1] == nil || args[1] == types.NullValue {
					return types.False
				}
				v, ok1 := toFloat64(args[0])
				th, ok2 := toFloat64(args[1])
				if !ok1 || !ok2 {
					return types.False
				}
				sid := string(args[2].(types.String))
				ruleID := string(args[3].(types.String))
				eff := jitter.EffectiveThreshold(th, sid, ruleID)
				return types.Bool(cmp(v, eff))
			}),
		),
	)
}

func toFloat64(v ref.Val) (float64, bool) {
	if v == nil || v == types.NullValue {
		return 0, false
	}
	switch n := v.Value().(type) {
	case int64:
		return float64(n), true
	case int:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float64:
		return n, true
	case float32:
		return float64(n), true
	default:
		return 0, false
	}
}

func (s *SafeExpressions) Compile(rawDSL string) (*CompiledExpr, error) {
	celText := TranslateDSL(rawDSL)
	parsed, iss := s.env.Compile(celText)
	if iss != nil && iss.Err() != nil {
		return nil, iss.Err()
	}
	prg, err := s.env.Program(parsed,
		cel.CostLimit(10_000),
		cel.InterruptCheckFrequency(100),
	)
	if err != nil {
		return nil, err
	}
	return &CompiledExpr{
		Raw:     rawDSL,
		CELText: celText,
		AST:     parsed,
		Program: prg,
	}, nil
}

func (s *SafeExpressions) EvalBool(c *CompiledExpr, vars map[string]any) (bool, error) {
	out, _, err := c.Program.Eval(vars)
	if err != nil {
		return false, err
	}
	b, ok := out.Value().(bool)
	if !ok {
		return false, fmt.Errorf("expression did not evaluate to bool, got %T", out.Value())
	}
	return b, nil
}
