package observe

import (
	"fmt"
	"reflect"
	"regexp"
	"strconv"
	"strings"
)

var forbiddenSegments = map[string]struct{}{
	"__proto__":   {},
	"prototype":   {},
	"constructor": {},
	"process":     {},
	"env":         {},
	"environ":     {},
	"globalThis":  {},
}

var (
	sensitiveKeyRe = regexp.MustCompile(`(?i)(pass(word|wd)?|secret|token|api[-_]?key|auth(orization)?|cookie|session|private[-_]?key|credential|email|phone|ssn|social[-_]?security|credit[-_]?card|card[-_]?number|cvv|iban)`)
	emailRe        = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)
	jwtRe          = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}`)
	secretPrefixRe = regexp.MustCompile(`\b(sk_(?:live|test)_[A-Za-z0-9]{12,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
	cardRe         = regexp.MustCompile(`\b(?:\d[ -]*?){13,19}\b`)
)

// RedactString strips JWTs, API keys, emails, and credit card patterns.
func RedactString(s string) string {
	out := jwtRe.ReplaceAllString(s, "[REDACTED_JWT]")
	out = secretPrefixRe.ReplaceAllString(out, "[REDACTED_KEY]")
	out = emailRe.ReplaceAllString(out, "[REDACTED_EMAIL]")
	out = cardRe.ReplaceAllString(out, "[REDACTED_CARD]")
	return out
}

// EvalContext holds arguments, return result, and error for declarative probe evaluation.
type EvalContext struct {
	Args   []any
	Result any
	Err    error
}

// ReadSafePath traverses maps, slices, and exported struct fields (matching JSON tag or field name)
// without ever invoking methods or panicking.
func ReadSafePath(ctx EvalContext, path string) (any, bool) {
	parts := strings.Split(path, ".")
	if len(parts) == 0 || len(parts) > 8 {
		return nil, false
	}
	var cur any
	switch parts[0] {
	case "args":
		cur = ctx.Args
	case "result":
		cur = ctx.Result
	case "error":
		if ctx.Err == nil {
			return nil, false
		}
		if len(parts) == 1 {
			return ctx.Err.Error(), true
		}
		if parts[1] == "message" && len(parts) == 2 {
			return ctx.Err.Error(), true
		}
		cur = ctx.Err
	default:
		return nil, false
	}

	for _, seg := range parts[1:] {
		if seg == "" {
			return nil, false
		}
		if _, bad := forbiddenSegments[seg]; bad {
			return nil, false
		}
		next, ok := safeStep(cur, seg)
		if !ok {
			return nil, false
		}
		cur = next
	}
	return cur, true
}

func safeStep(cur any, seg string) (any, bool) {
	if cur == nil {
		return nil, false
	}
	v := reflect.ValueOf(cur)
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return nil, false
		}
		v = v.Elem()
	}

	switch v.Kind() {
	case reflect.Slice, reflect.Array:
		idx, err := strconv.Atoi(seg)
		if err != nil || idx < 0 || idx >= v.Len() {
			return nil, false
		}
		return v.Index(idx).Interface(), true

	case reflect.Map:
		if v.Type().Key().Kind() == reflect.String {
			mv := v.MapIndex(reflect.ValueOf(seg))
			if !mv.IsValid() {
				return nil, false
			}
			return mv.Interface(), true
		}
		return nil, false

	case reflect.Struct:
		t := v.Type()
		for i := 0; i < t.NumField(); i++ {
			f := t.Field(i)
			if !f.IsExported() {
				continue
			}
			tag := f.Tag.Get("json")
			if tag != "" {
				tagName := strings.Split(tag, ",")[0]
				if tagName == seg {
					return v.Field(i).Interface(), true
				}
			}
			if f.Name == seg || strings.EqualFold(f.Name, seg) {
				return v.Field(i).Interface(), true
			}
		}
		return nil, false
	default:
		return nil, false
	}
}

func toFloat64(v any) (float64, bool) {
	switch n := v.(type) {
	case int:
		return float64(n), true
	case int8:
		return float64(n), true
	case int16:
		return float64(n), true
	case int32:
		return float64(n), true
	case int64:
		return float64(n), true
	case uint:
		return float64(n), true
	case uint8:
		return float64(n), true
	case uint16:
		return float64(n), true
	case uint32:
		return float64(n), true
	case uint64:
		return float64(n), true
	case float32:
		return float64(n), true
	case float64:
		return n, true
	default:
		return 0, false
	}
}

func valuesEqual(a, b any) bool {
	if fa, ok := toFloat64(a); ok {
		if fb, ok2 := toFloat64(b); ok2 {
			return fa == fb
		}
	}
	return reflect.DeepEqual(a, b)
}

// EvaluatePredicates checks every declarative predicate in a Live Observation spec.
func EvaluatePredicates(ctx EvalContext, preds []Predicate) bool {
	for _, p := range preds {
		val, exists := ReadSafePath(ctx, p.Path)
		if p.Exists != nil && exists != *p.Exists {
			return false
		}
		if p.Eq != nil && (!exists || !valuesEqual(val, p.Eq)) {
			return false
		}
		if p.Neq != nil && (exists && valuesEqual(val, p.Neq)) {
			return false
		}
		if p.Gt != nil {
			f, ok := toFloat64(val)
			if !exists || !ok || !(f > *p.Gt) {
				return false
			}
		}
		if p.Gte != nil {
			f, ok := toFloat64(val)
			if !exists || !ok || !(f >= *p.Gte) {
				return false
			}
		}
		if p.Lt != nil {
			f, ok := toFloat64(val)
			if !exists || !ok || !(f < *p.Lt) {
				return false
			}
		}
		if p.Lte != nil {
			f, ok := toFloat64(val)
			if !exists || !ok || !(f <= *p.Lte) {
				return false
			}
		}
		if p.Contains != nil {
			s, ok := val.(string)
			if !exists || !ok || !strings.Contains(s, *p.Contains) {
				return false
			}
		}
		if p.StartsWith != nil {
			s, ok := val.(string)
			if !exists || !ok || !strings.HasPrefix(s, *p.StartsWith) {
				return false
			}
		}
	}
	return true
}

// CaptureAttributes extracts and redacts attributes declared in a probe spec.
func CaptureAttributes(ctx EvalContext, fields map[string]CaptureField, redactPII bool, extraRedact []string) map[string]any {
	extra := make(map[string]struct{}, len(extraRedact))
	for _, k := range extraRedact {
		extra[strings.ToLower(k)] = struct{}{}
	}
	out := make(map[string]any, len(fields))
	for name, f := range fields {
		maxLen := f.MaxLen
		if maxLen <= 0 {
			maxLen = 256
		}
		_, inExtra := extra[strings.ToLower(name)]
		if redactPII && (sensitiveKeyRe.MatchString(name) || sensitiveKeyRe.MatchString(f.Path) || inExtra) {
			out[name] = "[REDACTED]"
			continue
		}
		raw, ok := ReadSafePath(ctx, f.Path)
		if !ok || raw == nil {
			continue
		}
		switch f.Type {
		case "boolean":
			if b, ok := raw.(bool); ok {
				out[name] = b
			}
		case "number":
			if n, ok := toFloat64(raw); ok {
				out[name] = n
			}
		default:
			s := fmt.Sprint(raw)
			if redactPII {
				s = RedactString(s)
			}
			if len(s) > maxLen {
				s = s[:maxLen] + "..."
			}
			out[name] = s
		}
	}
	return out
}
