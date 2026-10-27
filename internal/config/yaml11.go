// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"fmt"
	"math"
	"math/big"
	"regexp"
	"strconv"
	"strings"
)

// YAML 1.1 plain-scalar resolution as PyYAML's safe_load does it (R-CFG-2, Q-CFG-1). The patterns are PyYAML's resolver.py,
// tried in its order: bool, float, int, null, timestamp. Only plain (unquoted, untagged) scalars are resolved.
var (
	reBool = regexp.MustCompile(`\A(?:yes|Yes|YES|no|No|NO|true|True|TRUE|false|False|FALSE|on|On|ON|off|Off|OFF)\z`)
	reNull = regexp.MustCompile(`\A(?:~|null|Null|NULL|)\z`)
	reInt  = regexp.MustCompile(`\A(?:[-+]?0b[0-1_]+|[-+]?0[0-7_]+|[-+]?(?:0|[1-9][0-9_]*)|[-+]?0x[0-9a-fA-F_]+|[-+]?[1-9][0-9_]*(?::[0-5]?[0-9])+)\z`)

	reFloat = regexp.MustCompile(`\A(?:[-+]?(?:[0-9][0-9_]*)\.[0-9_]*(?:[eE][-+][0-9]+)?|\.[0-9][0-9_]*(?:[eE][-+][0-9]+)?` +
		`|[-+]?[0-9][0-9_]*(?::[0-5]?[0-9])+\.[0-9_]*|[-+]?\.(?:inf|Inf|INF)|\.(?:nan|NaN|NAN))\z`)

	reTimestamp = regexp.MustCompile(`\A(?:[0-9]{4}-[0-9]{2}-[0-9]{2}` +
		`|[0-9]{4}-[0-9]{1,2}-[0-9]{1,2}(?:[Tt]|[ \t]+)[0-9]{1,2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]*)?(?:[ \t]*(?:Z|[-+][0-9]{1,2}(?::[0-9]{2})?))?)\z`)
)

// resolvePlain gives the value of a plain scalar.
func resolvePlain(s string) any {
	switch {
	case reBool.MatchString(s):
		return boolValue(s)
	case reFloat.MatchString(s):
		return floatValue(s)
	case reInt.MatchString(s):
		return intValue(s)
	case reNull.MatchString(s):
		return nil
	case reTimestamp.MatchString(s):
		return Timestamp(s)
	}
	return s
}

func boolValue(s string) bool {
	switch strings.ToLower(s) {
	case "yes", "true", "on":
		return true
	}
	return false
}

func intValue(s string) any {
	v := strings.ReplaceAll(s, "_", "")
	neg := false
	if v[0] == '-' || v[0] == '+' {
		neg = v[0] == '-'
		v = v[1:]
	}
	n := new(big.Int)
	switch {
	case v == "0":
	case strings.HasPrefix(v, "0b"):
		n.SetString(v[2:], 2)
	case strings.HasPrefix(v, "0x"):
		n.SetString(v[2:], 16)
	case v[0] == '0':
		n.SetString(v[1:], 8)
	case strings.Contains(v, ":"):
		parts := strings.Split(v, ":")
		base := big.NewInt(1)
		for i := len(parts) - 1; i >= 0; i-- {
			d, _ := new(big.Int).SetString(parts[i], 10)
			n.Add(n, d.Mul(d, base))
			base = new(big.Int).Mul(base, big.NewInt(60))
		}
	default:
		n.SetString(v, 10)
	}
	if neg {
		n.Neg(n)
	}
	return normInt(n)
}

func floatValue(s string) float64 {
	v := strings.ToLower(strings.ReplaceAll(s, "_", ""))
	sign := 1.0
	if v[0] == '-' || v[0] == '+' {
		if v[0] == '-' {
			sign = -1
		}
		v = v[1:]
	}
	switch v {
	case ".inf":
		return sign * math.Inf(1)
	case ".nan":
		return math.NaN()
	}
	if strings.Contains(v, ":") {
		parts := strings.Split(v, ":")
		f, base := 0.0, 1.0
		for i := len(parts) - 1; i >= 0; i-- {
			d, _ := strconv.ParseFloat(parts[i], 64)
			f += d * base
			base *= 60
		}
		return sign * f
	}
	f, _ := strconv.ParseFloat(v, 64)
	return sign * f
}

// taggedScalar constructs a scalar with an explicit tag. Only the tags safe_load reads for scalars are supported.
func taggedScalar(tag, s string) (any, error) {
	switch tag {
	case "!!str":
		return s, nil
	case "!!null":
		return nil, nil
	case "!!bool":
		if !reBool.MatchString(s) {
			return nil, fmt.Errorf("invalid boolean %q", s)
		}
		return boolValue(s), nil
	case "!!int":
		// PyYAML builds an explicitly tagged int with int(), so any decimal text passes, not only the resolver's pattern.
		if reInt.MatchString(s) {
			return intValue(s), nil
		}
		n, ok := new(big.Int).SetString(strings.ReplaceAll(strings.TrimSpace(s), "_", ""), 10)
		if !ok {
			return nil, fmt.Errorf("invalid integer %q", s)
		}
		return normInt(n), nil
	case "!!float":
		if reFloat.MatchString(s) {
			return floatValue(s), nil
		}
		f, err := strconv.ParseFloat(strings.ReplaceAll(strings.TrimSpace(s), "_", ""), 64)
		if err != nil {
			return nil, fmt.Errorf("invalid float %q", s)
		}
		return f, nil
	case "!!timestamp":
		if !reTimestamp.MatchString(s) {
			return nil, fmt.Errorf("invalid timestamp %q", s)
		}
		return Timestamp(s), nil
	}
	return nil, fmt.Errorf("unsupported tag %s", tag)
}
