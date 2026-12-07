// SPDX-License-Identifier: GPL-2.0-only

package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// HATimingKey is the top-level key of dmzd.yml that carries the pair-wide HA timing values (R-CFG-63, Q-CFG-15): ha_timing.damping (the whole of
// ha.damping) and ha_timing.takeback.{delay, period}. The rest of ha (the role, the peer, the addresses, takeback.mode and .max) stays in node.yml. dmzd
// writes no ha_timing by default: docs/snippets/ha-timing.yml is the example.
const HATimingKey = "ha_timing"

// haTimingTakeback are the keys of ha.takeback that are timing values.
var haTimingTakeback = []string{"delay", "period"}

func isTakebackTiming(k string) bool {
	for _, t := range haTimingTakeback {
		if k == t {
			return true
		}
	}
	return false
}

// cutHATiming returns a copy of the ha value without its timing values, which it puts into *timing as {damping: ..., takeback: {delay, period}}
// (R-CFG-63), comments kept. An ha that is not a mapping is returned as it is.
func cutHATiming(ha *yaml.Node, timing **yaml.Node) *yaml.Node {
	if ha.Kind != yaml.MappingNode {
		return ha
	}
	put := func(k, v *yaml.Node) {
		if *timing == nil {
			*timing = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		}
		(*timing).Content = append((*timing).Content, k, v)
	}
	cp := *ha
	cp.Content = nil
	for i := 0; i+1 < len(ha.Content); i += 2 {
		k, v := ha.Content[i], ha.Content[i+1]
		switch {
		case k.Value == "damping":
			put(k, v)
		case k.Value == "takeback" && v.Kind == yaml.MappingNode:
			rest := *v
			rest.Content = nil
			moved := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			for j := 0; j+1 < len(v.Content); j += 2 {
				if isTakebackTiming(v.Content[j].Value) {
					moved.Content = append(moved.Content, v.Content[j], v.Content[j+1])
				} else {
					rest.Content = append(rest.Content, v.Content[j], v.Content[j+1])
				}
			}
			if len(moved.Content) > 0 {
				put(&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "takeback"}, moved)
			}
			if len(rest.Content) > 0 {
				cp.Content = append(cp.Content, k, &rest)
			}
		default:
			cp.Content = append(cp.Content, k, v)
		}
	}
	return &cp
}

// foldHATiming puts dmzd.yml's ha_timing into the merged mapping's ha (R-CFG-63): damping as ha.damping, takeback.{delay, period} into ha.takeback. An
// ha_timing without an ha in node.yml, or with another key, is refused; a value node.yml also has is replaced by dmzd.yml's, with a warning.
func foldHATiming(out, timing *yaml.Node) ([]string, error) {
	if timing == nil {
		return nil, nil
	}
	if timing.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %s must be a mapping (damping, takeback)", MainFile, HATimingKey)
	}
	ha := keyValue(out, "ha")
	if ha == nil || ha.Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s: %s is set, but %s has no ha section", MainFile, HATimingKey, NodeFile)
	}
	var warns []string
	both := func(name string) {
		warns = append(warns, fmt.Sprintf("ha.%s is in both %s and %s (%s); %s's is used, remove the copy from %s (the next write moves it, R-CFG-63)",
			name, NodeFile, MainFile, HATimingKey, MainFile, NodeFile))
	}
	set := func(m *yaml.Node, k, v *yaml.Node, name string) {
		for x := 0; x+1 < len(m.Content); x += 2 {
			if m.Content[x].Value == k.Value {
				m.Content[x+1] = v
				both(name)
				return
			}
		}
		m.Content = append(m.Content, k, v)
	}
	for i := 0; i+1 < len(timing.Content); i += 2 {
		k, v := timing.Content[i], timing.Content[i+1]
		switch k.Value {
		case "damping":
			set(ha, k, v, "damping")
		case "takeback":
			if v.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%s: %s.takeback must be a mapping (delay, period)", MainFile, HATimingKey)
			}
			tb := keyValue(ha, "takeback")
			if tb == nil {
				tb = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				ha.Content = append(ha.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "takeback"}, tb)
			}
			if tb.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("%s: ha.takeback must be a mapping", NodeFile)
			}
			for j := 0; j+1 < len(v.Content); j += 2 {
				tk := v.Content[j]
				if !isTakebackTiming(tk.Value) {
					return nil, fmt.Errorf("%s: %s.takeback.%s: only delay and period belong in dmzd.yml (Q-CFG-15); the other takeback keys stay in %s", MainFile, HATimingKey, tk.Value, NodeFile)
				}
				set(tb, tk, v.Content[j+1], "takeback."+tk.Value)
			}
		default:
			return nil, fmt.Errorf("%s: %s.%s: only damping and takeback (delay, period) belong in %s (Q-CFG-15)", MainFile, HATimingKey, k.Value, HATimingKey)
		}
	}
	return warns, nil
}
