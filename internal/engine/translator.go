package engine

import (
	"strings"
	"unicode"
)

var jitterFuncs = map[string]bool{
	"jgt":  true,
	"jgte": true,
	"jlt":  true,
	"jlte": true,
}

// TranslateDSL translates rule DSL syntax to CEL syntax while skipping string literals:
//   - `and` -> `&&`, `or` -> `||`, `not` -> `!`
//   - injects `__sid__, __rule_id__` into `jgt/jgte/jlt/jlte(a, b)` calls so compiled cel.Program
//     remains 100% immutable and lock-free across concurrent goroutines.
// Note: CEL natively supports `in [...]` and `!= null`.
func TranslateDSL(src string) string {
	// Pass 1: keyword translation (and/or/not) skipping string literals.
	step1 := translateKeywords(src)
	// Pass 2: rewrite jgt/jgte/jlt/jlte(a, b) -> jgt/jgte/jlt/jlte(a, b, __sid__, __rule_id__)
	return injectJitterContext(step1)
}

func isIdentStart(r rune) bool {
	return r == '_' || unicode.IsLetter(r)
}

func isIdentPart(r rune) bool {
	return r == '_' || unicode.IsLetter(r) || unicode.IsDigit(r)
}

func translateKeywords(src string) string {
	runes := []rune(src)
	var b strings.Builder
	b.Grow(len(src) + 16)
	n := len(runes)
	for i := 0; i < n; {
		ch := runes[i]
		if ch == '\'' || ch == '"' {
			quote := ch
			b.WriteRune(ch)
			i++
			for i < n {
				c := runes[i]
				b.WriteRune(c)
				i++
				if c == '\\' && i < n {
					b.WriteRune(runes[i])
					i++
					continue
				}
				if c == quote {
					break
				}
			}
			continue
		}
		if isIdentStart(ch) {
			start := i
			for i < n && isIdentPart(runes[i]) {
				i++
			}
			word := string(runes[start:i])
			switch word {
			case "and":
				b.WriteString("&&")
			case "or":
				b.WriteString("||")
			case "not":
				b.WriteString("!")
			default:
				b.WriteString(word)
			}
			continue
		}
		b.WriteRune(ch)
		i++
	}
	return b.String()
}

func injectJitterContext(src string) string {
	runes := []rune(src)
	var b strings.Builder
	b.Grow(len(src) + 64)
	n := len(runes)
	for i := 0; i < n; {
		ch := runes[i]
		if ch == '\'' || ch == '"' {
			quote := ch
			b.WriteRune(ch)
			i++
			for i < n {
				c := runes[i]
				b.WriteRune(c)
				i++
				if c == '\\' && i < n {
					b.WriteRune(runes[i])
					i++
					continue
				}
				if c == quote {
					break
				}
			}
			continue
		}
		if isIdentStart(ch) {
			start := i
			for i < n && isIdentPart(runes[i]) {
				i++
			}
			word := string(runes[start:i])
			if jitterFuncs[word] {
				// Skip optional whitespace before '('
				j := i
				for j < n && unicode.IsSpace(runes[j]) {
					j++
				}
				if j < n && runes[j] == '(' {
					// Find matching ')'
					depth := 1
					k := j + 1
					for k < n && depth > 0 {
						ck := runes[k]
						if ck == '\'' || ck == '"' {
							q := ck
							k++
							for k < n {
								if runes[k] == '\\' && k+1 < n {
									k += 2
									continue
								}
								if runes[k] == q {
									k++
									break
								}
								k++
							}
							continue
						}
						if ck == '(' {
							depth++
						} else if ck == ')' {
							depth--
							if depth == 0 {
								break
							}
						}
						k++
					}
					if depth == 0 {
						inner := injectJitterContext(string(runes[j+1 : k]))
						b.WriteString(word)
						b.WriteRune('(')
						b.WriteString(inner)
						b.WriteString(", __sid__, __rule_id__)")
						i = k + 1
						continue
					}
				}
			}
			b.WriteString(word)
			continue
		}
		b.WriteRune(ch)
		i++
	}
	return b.String()
}
