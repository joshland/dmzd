// SPDX-License-Identifier: GPL-2.0-only

package pyyaml

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// COMPATIBILITY SHIM (A-7): this reproduces PyYAML byte for byte, for the inherited goldens and the formula's documents. New code must not import it
// for new output; a new file format gets its own typed encoder.
//
// A minimal emitter for what PyYAML's yaml.dump(data, Dumper=SafeDumper, sort_keys=False, default_flow_style=False) writes for
// nested mappings, sequences, strings, booleans and integers. It ports PyYAML's scalar analysis (plain / single quoted / double
// quoted) and its implicit resolver, so a string that would read back as another type is quoted. Not ported: line breaks inside a string (the emitter panics), line folding of long
// scalars that contain spaces (width 80), and anchors/aliases (the data has none), and non-string mapping keys.
// Values: Map, []any, string, bool, int, int64.

// KV is one key and value of a Map.
type KV struct {
	K any // a string, or a scalar key (integers)
	V any
}

// Map is a mapping in key order.
type Map []KV

// M builds a Map from alternating keys and values: M("a", 1, "b", 2).
func M(kv ...any) Map {
	m := make(Map, 0, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m = append(m, KV{kv[i], kv[i+1]})
	}
	return m
}

// Dump returns the document text as yaml.dump does, ending in a newline.
func Dump(v any) string {
	var b strings.Builder
	switch x := v.(type) {
	case Map:
		if len(x) == 0 {
			return "{}\n"
		}
		yamlMap(&b, x, 0, false)
	case []any:
		if len(x) == 0 {
			return "[]\n"
		}
		yamlSeq(&b, x, 0, false)
	default:
		b.WriteString(yamlScalar(v) + "\n")
	}
	return b.String()
}

func yamlEmpty(v any) (string, bool) {
	switch x := v.(type) {
	case Map:
		if len(x) == 0 {
			return "{}", true
		}
	case []any:
		if len(x) == 0 {
			return "[]", true
		}
	}
	return "", false
}

// yamlMap writes a block mapping at indent; inline: the first line continues the current line ("- k: v").
func yamlMap(b *strings.Builder, m Map, indent int, inline bool) {
	for i, kv := range m {
		if !(inline && i == 0) {
			b.WriteString(strings.Repeat(" ", indent))
		}
		if ks, ok := kv.K.(string); ok && (ks == "" || len(ks) >= 128) {
			panic("pyyaml: the emitter does not support empty or very long mapping keys") // PyYAML writes them as `? key`
		}
		b.WriteString(yamlScalar(kv.K))
		b.WriteString(":")
		yamlValue(b, kv.V, indent, true)
	}
}

// yamlValue writes the value after "key:" (afterKey) or after "- ".
func yamlValue(b *strings.Builder, v any, indent int, afterKey bool) {
	if e, ok := yamlEmpty(v); ok {
		b.WriteString(" " + e + "\n")
		return
	}
	switch x := v.(type) {
	case Map:
		if afterKey {
			b.WriteString("\n")
			yamlMap(b, x, indent+2, false)
		} else {
			b.WriteString(" ")
			yamlMap(b, x, indent+2, true)
		}
	case []any:
		if afterKey {
			b.WriteString("\n")
			yamlSeq(b, x, indent, false) // a sequence in a mapping is not indented
		} else {
			b.WriteString(" ")
			yamlSeq(b, x, indent+2, true)
		}
	default:
		b.WriteString(" " + yamlScalar(v) + "\n")
	}
}

func yamlSeq(b *strings.Builder, s []any, indent int, inline bool) {
	for i, e := range s {
		if !(inline && i == 0) {
			b.WriteString(strings.Repeat(" ", indent))
		}
		b.WriteString("-")
		yamlValue(b, e, indent, false)
	}
}

// Plain is a scalar written as it is (a date, for instance).
type Plain string

func yamlScalar(v any) string {
	switch x := v.(type) {
	case nil:
		return "null"
	case Plain:
		return string(x)
	case *big.Int:
		return x.String()
	case float64:
		return yamlFloat(x)
	case bool:
		if x {
			return "true"
		}
		return "false"
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case string:
		return yamlString(x)
	}
	panic(fmt.Sprintf("pyyaml: cannot write %T as YAML", v))
}

// The implicit resolvers of PyYAML's Resolver, as (tag, regexp, first characters); a plain scalar that matches one is not a str.
var yamlResolvers = func() []*regexp.Regexp {
	res := []string{
		`^(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)$`,
		`^(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)$`,
		`^(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))$`,
		`^(?:<<)$`,
		`^(?:~|null|Null|NULL|)$`,
		`^(?:[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]|[0-9][0-9][0-9][0-9]-[0-9][0-9]?-[0-9][0-9]?(?:[Tt]|[ \t]+)[0-9][0-9]?:[0-9][0-9]:[0-9][0-9](?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9][0-9]?(?::[0-9][0-9])?))?)$`,
		`^(?:=)$`,
	}
	out := make([]*regexp.Regexp, len(res))
	for i, r := range res {
		out[i] = regexp.MustCompile(r)
	}
	return out
}()

func yamlImplicit(s string) bool {
	for _, r := range yamlResolvers {
		if r.MatchString(s) {
			return true
		}
	}
	return false
}

type yamlAnalysis struct {
	multiline                            bool
	allowFlowPlain, allowBlockPlain      bool
	allowSingleQuoted, allowDoubleQuoted bool
}

// yamlAnalyze ports Emitter.analyze_scalar. allow_unicode is off, so a non-ASCII character is a special character.
func yamlAnalyze(s string) yamlAnalysis {
	a := yamlAnalysis{allowFlowPlain: true, allowBlockPlain: true, allowSingleQuoted: true, allowDoubleQuoted: true}
	if s == "" {
		a.multiline = false
		a.allowFlowPlain = false
		return a
	}
	var blockInd, flowInd, lineBreaks, specialChars bool
	var leadingSpace, leadingBreak, trailingSpace, trailingBreak, breakSpace, spaceBreak bool
	preceededByWhitespace := true
	previousSpace, previousBreak := false, false
	rs := []rune(s)
	if strings.HasPrefix(s, "---") || strings.HasPrefix(s, "...") {
		blockInd, flowInd = true, true
	}
	isWS := func(r rune) bool {
		return r == 0 || r == ' ' || r == '\t' || r == '\r' || r == '\n' || r == 0x85 || r == 0x2028 || r == 0x2029
	}
	for index, ch := range rs {
		if index == 0 {
			if strings.ContainsRune("#,[]{}&*!|>'\"%@`", ch) {
				flowInd, blockInd = true, true
			}
			if ch == '?' || ch == ':' {
				flowInd = true
				if len(rs) == 1 || isWS(rs[1]) {
					blockInd = true
				}
			}
			if ch == '-' && (len(rs) == 1 || isWS(rs[1])) {
				flowInd, blockInd = true, true
			}
		} else {
			if strings.ContainsRune(",?[]{}", ch) {
				flowInd = true
			}
			if ch == ':' {
				flowInd = true
				if index+1 >= len(rs) || isWS(rs[index+1]) {
					blockInd = true
				}
			}
			if ch == '#' && preceededByWhitespace {
				flowInd, blockInd = true, true
			}
		}
		if ch == '\n' || ch == 0x85 || ch == 0x2028 || ch == 0x2029 {
			lineBreaks = true
		}
		if !(ch == '\n' || (ch >= 0x20 && ch <= 0x7e)) {
			// allow_unicode is false: only printable ASCII is not special
			specialChars = true
		}
		if ch == ' ' {
			if index == 0 {
				leadingSpace = true
			}
			if index == len(rs)-1 {
				trailingSpace = true
			}
			if previousBreak {
				breakSpace = true
			}
			previousSpace, previousBreak = true, false
		} else if ch == '\n' || ch == 0x85 || ch == 0x2028 || ch == 0x2029 {
			if index == 0 {
				leadingBreak = true
			}
			if index == len(rs)-1 {
				trailingBreak = true
			}
			if previousSpace {
				spaceBreak = true
			}
			previousSpace, previousBreak = false, true
		} else {
			previousSpace, previousBreak = false, false
		}
		preceededByWhitespace = isWS(ch)
	}
	a.multiline = lineBreaks
	if leadingSpace || leadingBreak || trailingSpace || trailingBreak {
		a.allowFlowPlain, a.allowBlockPlain = false, false
	}
	if trailingSpace {
		a.allowBlockPlain = false
	}
	if breakSpace {
		a.allowFlowPlain, a.allowBlockPlain, a.allowSingleQuoted = false, false, false
	}
	if spaceBreak || specialChars {
		a.allowFlowPlain, a.allowBlockPlain, a.allowSingleQuoted = false, false, false
	}
	if lineBreaks {
		a.allowFlowPlain, a.allowBlockPlain = false, false
	}
	if flowInd {
		a.allowFlowPlain = false
	}
	if blockInd {
		a.allowBlockPlain = false
	}
	return a
}

// yamlString picks the style as Emitter.choose_scalar_style does for a block-context, non-simple-key-restricted scalar.
func yamlString(s string) string {
	a := yamlAnalyze(s)
	if a.multiline {
		panic("render: YAML emitter does not support strings with line breaks") // the config data never has them (validated)
	}
	if a.allowBlockPlain && !a.multiline && !yamlImplicit(s) {
		return s
	}
	if a.allowSingleQuoted {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return yamlDouble(s)
}

var yamlEscapes = map[rune]string{0: "0", 7: "a", 8: "b", 9: "t", 10: "n", 11: "v", 12: "f", 13: "r", 27: "e", '"': "\"", '\\': "\\", 0x85: "N", 0xa0: "_", 0x2028: "L", 0x2029: "P"}

func yamlDouble(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case yamlEscapes[r] != "" && (r == '"' || r == '\\' || !(r >= 0x20 && r <= 0x7e)):
			b.WriteString("\\" + yamlEscapes[r])
		case r >= 0x20 && r <= 0x7e:
			b.WriteRune(r)
		case r <= 0xff:
			fmt.Fprintf(&b, "\\x%02X", r)
		case r <= 0xffff:
			fmt.Fprintf(&b, "\\u%04X", r)
		default:
			fmt.Fprintf(&b, "\\U%08X", r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// yamlFloat is PyYAML's represent_float: Python's repr, lower case, with ".0" before an exponent that has no point.
func yamlFloat(f float64) string {
	switch {
	case math.IsNaN(f):
		return ".nan"
	case math.IsInf(f, 1):
		return ".inf"
	case math.IsInf(f, -1):
		return "-.inf"
	}
	str := strconv.FormatFloat(f, 'e', -1, 64) // d.ddde±XX
	mant, expS, _ := strings.Cut(str, "e")
	exp, _ := strconv.Atoi(expS)
	neg := strings.HasPrefix(mant, "-")
	digits := strings.Replace(strings.TrimPrefix(mant, "-"), ".", "", 1)
	var out string
	switch {
	case exp < -4 || exp >= 16:
		out = digits[:1]
		if len(digits) > 1 {
			out += "." + digits[1:]
		}
		sign := "+"
		if exp < 0 {
			sign, exp = "-", -exp
		}
		out += fmt.Sprintf("e%s%02d", sign, exp)
	case exp >= 0:
		for len(digits) < exp+1 {
			digits += "0"
		}
		out = digits[:exp+1] + "."
		if rest := digits[exp+1:]; rest != "" {
			out += rest
		} else {
			out += "0"
		}
	default:
		out = "0." + strings.Repeat("0", -exp-1) + digits
	}
	if neg {
		out = "-" + out
	}
	if !strings.Contains(out, ".") && strings.Contains(out, "e") {
		out = strings.Replace(out, "e", ".0e", 1)
	}
	return out
}
