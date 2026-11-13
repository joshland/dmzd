// SPDX-License-Identifier: GPL-2.0-only

// Package shaping is the `wan.shaping` section (schema_version 2; F-1, Q-NET-5): CAKE on the WAN. It decodes and validates the section, builds the
// tc argument lists the shaping script runs (R-NET-12), carries the JSON Schema fragment for schema_v2.json, and keeps the passive peak of the WAN's
// interface counters that `dmzctl shaping status` shows (R-CLI-50).
package shaping

import (
	"fmt"
	"math/big"
	"regexp"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Keys are the keys of the section.
var Keys = []string{"down", "up", "overhead", "nat", "ack_filter"}

// OverheadKeywords are CAKE's link-layer keywords (tc-cake(8)); "ethernet" is the default.
var OverheadKeywords = []string{"ethernet", "ether-vlan", "docsis", "pppoe-ptm", "bridged-ptm", "pppoa-vcmux", "pppoa-llc", "pppoe-vcmux", "pppoe-llcsnap",
	"bridged-vcmux", "bridged-llcsnap", "ipoa-vcmux", "ipoa-llcsnap", "conservative"}

// Overhead byte counts CAKE accepts.
const (
	OverheadMin = -64
	OverheadMax = 256
)

// RatePattern is a tc rate with a unit: 450mbit, 1gbit, 38.5mbit, 900kbit. A bare number is refused: dmzd does not guess a unit.
const RatePattern = `^([1-9][0-9]*|0\.[0-9]+|[1-9][0-9]*\.[0-9]+)(bit|kbit|mbit|gbit)$`

var rateRE = regexp.MustCompile(RatePattern)

// Config is the section after validation.
type Config struct {
	Down      string `json:"down"`       // rate with unit, applied to the IFB device (ingress)
	Up        string `json:"up"`         // rate with unit, applied to the WAN interface (egress)
	Overhead  string `json:"overhead"`   // a CAKE keyword or a byte count, as tc words ("ethernet", "overhead 38")
	NAT       bool   `json:"nat"`        // per-host fairness behind NAT (default true)
	AckFilter bool   `json:"ack_filter"` // upstream only (default false)
}

// ValidRate reports whether s is a rate with a unit.
func ValidRate(s string) bool { return rateRE.MatchString(s) }

func isKeyword(s string) bool {
	for _, k := range OverheadKeywords {
		if k == s {
			return true
		}
	}
	return false
}

// IFBName is the ingress device of a WAN interface (R-NET-12).
func IFBName(wan string) string { return "ifb-" + wan }

// NameOK reports whether the IFB name for wan fits a Linux interface name (15 characters).
func NameOK(wan string) bool { return len(IFBName(wan)) <= 15 }

// Decode reads and validates the section. errs are "wan.shaping...: text" lines; the Config is nil when there are any.
func Decode(v any) (*Config, []string) {
	m, ok := v.(*config.Map)
	if !ok {
		return nil, []string{"wan.shaping: must be a mapping with down and up (Q-NET-5)"}
	}
	var errs []string
	for _, k := range m.Keys() {
		s, _ := k.(string)
		known := false
		for _, a := range Keys {
			known = known || a == s
		}
		if !known {
			errs = append(errs, fmt.Sprintf("wan.shaping.%v: unknown key", k))
		}
	}
	c := &Config{Overhead: "ethernet", NAT: true}
	rate := func(key string, dst *string) {
		x, present := m.Get(key)
		if !present {
			errs = append(errs, "wan.shaping."+key+": required, down and up both (Q-NET-5)")
			return
		}
		s, ok := x.(string)
		if !ok || !ValidRate(s) {
			errs = append(errs, "wan.shaping."+key+": must be a rate with a unit such as 450mbit (bit, kbit, mbit or gbit; Q-NET-5)")
			return
		}
		*dst = s
	}
	rate("down", &c.Down)
	rate("up", &c.Up)
	if x, present := m.Get("overhead"); present {
		switch o := x.(type) {
		case string:
			if !isKeyword(o) {
				errs = append(errs, "wan.shaping.overhead: must be one of "+strings.Join(OverheadKeywords, ", ")+" or a number of bytes (Q-NET-5)")
			} else {
				c.Overhead = o
			}
		case int64:
			if o < OverheadMin || o > OverheadMax {
				errs = append(errs, fmt.Sprintf("wan.shaping.overhead: %d bytes is outside %d to %d (Q-NET-5)", o, OverheadMin, OverheadMax))
			} else {
				c.Overhead = fmt.Sprintf("overhead %d", o)
			}
		case *big.Int:
			errs = append(errs, fmt.Sprintf("wan.shaping.overhead: outside %d to %d bytes (Q-NET-5)", OverheadMin, OverheadMax))
		default:
			errs = append(errs, "wan.shaping.overhead: must be a CAKE keyword or a number of bytes (Q-NET-5)")
		}
	}
	for _, key := range []string{"nat", "ack_filter"} {
		x, present := m.Get(key)
		if !present {
			continue
		}
		b, ok := x.(bool)
		if !ok {
			errs = append(errs, "wan.shaping."+key+": must be true or false (Q-NET-5)")
			continue
		}
		if key == "nat" {
			c.NAT = b
		} else {
			c.AckFilter = b
		}
	}
	if len(errs) > 0 {
		return nil, errs
	}
	return c, nil
}

// EgressArgs is the CAKE argument list for the WAN interface (egress, at `up`): R-NET-12.
func (c *Config) EgressArgs() string {
	a := []string{"bandwidth " + c.Up, c.Overhead, c.natWord(), "dual-srchost"}
	if c.AckFilter {
		a = append(a, "ack-filter")
	}
	return strings.Join(a, " ")
}

// IngressArgs is the CAKE argument list for the IFB device (ingress, at `down`): R-NET-12. The ACK filter is upstream only.
func (c *Config) IngressArgs() string {
	return strings.Join([]string{"bandwidth " + c.Down, c.Overhead, c.natWord(), "dual-dsthost", "ingress"}, " ")
}

func (c *Config) natWord() string {
	if c.NAT {
		return "nat"
	}
	return "nonat"
}

// SchemaFragment is the JSON Schema of `wan.shaping` for schema_v2.json (schema_version 2 only).
func SchemaFragment() map[string]any {
	rate := func(d string) map[string]any {
		return map[string]any{"type": "string", "pattern": RatePattern, "description": d}
	}
	kw := make([]any, len(OverheadKeywords))
	for i, k := range OverheadKeywords {
		kw[i] = k
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"description":          "CAKE traffic shaping on the WAN (F-1, Q-NET-5); schema_version 2 only; absent means no shaping. down and up are both required.",
		"required":             []any{"down", "up"},
		"properties": map[string]any{
			"down": rate("Download rate with a unit (bit, kbit, mbit, gbit), a little under the real line rate; applied on the IFB device ifb-<wan>."),
			"up":   rate("Upload rate with a unit, a little under the real line rate; applied on the WAN interface."),
			"overhead": map[string]any{
				"description": "Link-layer overhead: a CAKE keyword (default ethernet) or a number of bytes.",
				"default":     "ethernet",
				"oneOf": []any{
					map[string]any{"enum": kw},
					map[string]any{"type": "integer", "minimum": OverheadMin, "maximum": OverheadMax},
				},
			},
			"nat":        map[string]any{"type": "boolean", "default": true, "description": "Per-host fairness behind NAT."},
			"ack_filter": map[string]any{"type": "boolean", "default": false, "description": "Filter redundant TCP ACKs on the upstream only."},
		},
	}
}
