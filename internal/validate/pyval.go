// SPDX-License-Identifier: GPL-2.0-only

// Package validate implements the validation of a loaded gateway.yml (spec file 02, R-VAL-1 to R-VAL-432). The result is an
// ordered list of `<path>: <text>` lines that must equal the formula's, character for character, so the values of the
// loaded document are handled with the semantics the reference has (Python truthiness, str(), repr(), equality).
package validate

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

type dict = *config.Map

var emptyDict = config.NewMap()

// get is dict.get(k): nil when absent or null.
func get(d dict, k string) any  { v, _ := d.Get(k); return v }
func has(d dict, k string) bool { _, ok := d.Get(k); return ok }

// getd is dict.get(k, def).
func getd(d dict, k string, def any) any {
	if v, ok := d.Get(k); ok {
		return v
	}
	return def
}

// truthy is Python truthiness (R-VAL-3).
func truthy(v any) bool {
	switch v := v.(type) {
	case nil:
		return false
	case bool:
		return v
	case int64:
		return v != 0
	case *big.Int:
		return v.Sign() != 0
	case float64:
		return v != 0
	case string:
		return v != ""
	case []any:
		return len(v) > 0
	case *config.Map:
		return v.Len() > 0
	}
	return true
}

// asBig returns an integer value (not a boolean, which the Go types already keep apart).
func asBig(v any) (*big.Int, bool) {
	switch v := v.(type) {
	case int64:
		return big.NewInt(v), true
	case *big.Int:
		return v, true
	}
	return nil, false
}

// intIn is _int_in: an integer (booleans refused) within lo..hi.
func intIn(v any, lo, hi int64) bool {
	n, ok := asBig(v)
	return ok && n.Cmp(big.NewInt(lo)) >= 0 && n.Cmp(big.NewInt(hi)) <= 0
}

// intAtLeast is isinstance(v, int) and v >= lo.
func intAtLeast(v any, lo int64) bool {
	n, ok := asBig(v)
	return ok && n.Cmp(big.NewInt(lo)) >= 0
}

// isStr reports whether v is a string equal to one of opts (x in ("a", "b") for any x).
func isStr(v any, opts ...string) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	for _, o := range opts {
		if s == o {
			return true
		}
	}
	return false
}

// nonstr is _nonstr: a value given where the spec says string that is not one (R-CFG-4, Q-CFG-3). Null is left to its own rules.
func nonstr(v any) bool { _, ok := v.(string); return v != nil && !ok }

func isBool(v any) bool { _, ok := v.(bool); return ok }

// pyEq is Python's == for loaded values.
func pyEq(a, b any) bool {
	if na, ok := numOf(a); ok {
		nb, ok := numOf(b)
		return ok && na == nb
	}
	switch a := a.(type) {
	case nil:
		return b == nil
	case string:
		s, ok := b.(string)
		return ok && s == a
	case *big.Int:
		bb, ok := b.(*big.Int)
		return ok && a.Cmp(bb) == 0
	case []any:
		l, ok := b.([]any)
		if !ok || len(l) != len(a) {
			return false
		}
		for i := range a {
			if !pyEq(a[i], l[i]) {
				return false
			}
		}
		return true
	case *config.Map:
		m, ok := b.(*config.Map)
		if !ok || m.Len() != a.Len() {
			return false
		}
		for _, k := range a.Keys() {
			x, _ := a.Get(k)
			y, ok := m.Get(k)
			if !ok || !pyEq(x, y) {
				return false
			}
		}
		return true
	case config.Timestamp:
		t, ok := b.(config.Timestamp)
		return ok && t == a
	}
	return false
}

// numOf gives the numeric value of bool/int64/float64 (True == 1, 1 == 1.0).
func numOf(v any) (float64, bool) {
	switch v := v.(type) {
	case bool:
		if v {
			return 1, true
		}
		return 0, true
	case int64:
		return float64(v), true
	case float64:
		return v, true
	}
	return 0, false
}

// iterate is `for x in v` for a value that is truthy: a list by its entries, a string by its characters, a mapping by its keys.
// ok is false for what Python cannot iterate (a number, a boolean): R-VAL-16.
func iterate(v any) (items []any, ok bool) {
	switch v := v.(type) {
	case nil:
		return nil, true
	case []any:
		return v, true
	case string:
		for _, r := range v {
			items = append(items, string(r))
		}
		return items, true
	case *config.Map:
		return v.Keys(), true
	}
	return nil, false
}

// pystr is Python's str().
func pystr(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	return pyrepr(v)
}

// pyrepr is Python's repr().
func pyrepr(v any) string {
	switch v := v.(type) {
	case nil:
		return "None"
	case bool:
		if v {
			return "True"
		}
		return "False"
	case int64:
		return strconv.FormatInt(v, 10)
	case *big.Int:
		return v.String()
	case float64:
		return pyFloat(v)
	case string:
		return reprStr(v)
	case config.Timestamp:
		return string(v)
	case []any:
		parts := make([]string, len(v))
		for i, x := range v {
			parts[i] = pyrepr(x)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	case *config.Map:
		parts := make([]string, 0, v.Len())
		for _, k := range v.Keys() {
			x, _ := v.Get(k)
			parts = append(parts, pyrepr(k)+": "+pyrepr(x))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	}
	return fmt.Sprint(v)
}

// reprStr is repr(str): single quotes unless the text has a ' and no ".
func reprStr(s string) string {
	q := byte('\'')
	if strings.Contains(s, "'") && !strings.Contains(s, `"`) {
		q = '"'
	}
	var b strings.Builder
	b.WriteByte(q)
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		switch {
		case r == rune(q) || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i-1])
		case r < 0x7f || unicode.IsPrint(r):
			b.WriteRune(r)
		case r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case r < 0x10000:
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			fmt.Fprintf(&b, `\U%08x`, r)
		}
	}
	b.WriteByte(q)
	return b.String()
}

// pyFloat is repr(float): shortest round trip, positional between 1e-4 and 1e16.
func pyFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return "nan"
	case math.IsInf(f, 1):
		return "inf"
	case math.IsInf(f, -1):
		return "-inf"
	}
	s := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, expS, _ := strings.Cut(s, "e")
	exp, _ := strconv.Atoi(expS)
	neg := strings.HasPrefix(mant, "-")
	digits := strings.Replace(strings.TrimPrefix(mant, "-"), ".", "", 1)
	var out string
	if exp < -4 || exp >= 16 {
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign, exp = "-", -exp
		}
		out += fmt.Sprintf("e%s%02d", sign, exp)
	} else if exp >= 0 {
		for len(digits) < exp+1 {
			digits += "0"
		}
		out = digits[:exp+1] + "."
		if rest := digits[exp+1:]; rest != "" {
			out += rest
		} else {
			out += "0"
		}
	} else {
		out = "0." + strings.Repeat("0", -exp-1) + digits
	}
	if neg {
		out = "-" + out
	}
	return out
}

func emptyDictNew() dict { return config.NewMap() }

// isAbs is `isinstance(v, str) and os.path.isabs(v)`.
func isAbs(v any) bool { return hasPrefixStr(v, "/") }

func hasPrefixStr(v any, prefix string) bool {
	s, ok := v.(string)
	return ok && strings.HasPrefix(s, prefix)
}

// windowMatch is the takeback window pattern on a string value (nil for anything else).
func windowMatch(v any) []string {
	s, ok := v.(string)
	if !ok {
		return nil
	}
	return reWindow.FindStringSubmatch(s)
}

// hostLabel is the text of a hostname-like value: a string, or a non-negative YAML integer as its decimal string (Q-CFG-8; an integer is a
// valid hostname). It does not check the label shape.
func hostLabel(v any) (string, bool) {
	switch x := v.(type) {
	case string:
		return x, true
	case int64:
		if x >= 0 {
			return strconv.FormatInt(x, 10), true
		}
	}
	return "", false
}

// matchHost is matchStr for a hostname-like key (Q-CFG-8): an integer is its decimal string.
func matchHost(re *regexp.Regexp, v any) bool {
	s, ok := hostLabel(v)
	return ok && re.MatchString(s)
}
