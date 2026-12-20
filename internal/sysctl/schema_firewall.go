// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// FirewallSchemaFragment is the keys schema 2 adds to the v1 `firewall` section: hold_strict (R-FW-42, Q-FW-18).
func FirewallSchemaFragment() map[string]any {
	return map[string]any{
		"type":        "object",
		"description": "Keys added to the v1 firewall section.",
		"properties": map[string]any{
			"hold_strict": map[string]any{
				"type":        "boolean",
				"default":     false,
				"description": "While only the hold ruleset is loaded, admit ssh on the LAN side only from the configured LAN networks, not from the private ranges (R-FW-42, Q-FW-18). Needs hold_ssh: lan. With no network configured the private ranges still apply.",
			},
			"aliases": map[string]any{"type": "array", "description": "Named address and port lists for rules (R-FW-52, Q-FW-21): each becomes an nft named set.",
				"items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"name", "type", "items"},
					"properties": map[string]any{
						"name":    map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9_]{0,30}$"},
						"type":    map[string]any{"type": "string", "enum": []string{"host", "network", "port"}},
						"items":   map[string]any{"type": "array", "minItems": 1, "maxItems": 4096, "items": map[string]any{"type": []string{"string", "integer"}}},
						"comment": map[string]any{"type": "string"},
					}}},
			"groups": map[string]any{"type": "object", "description": "Interface groups a rule may name (R-FW-53).",
				"additionalProperties": map[string]any{"type": "array", "minItems": 2, "maxItems": 32, "items": map[string]any{"type": "string"}}},
			"rules": map[string]any{"type": "array", "description": "Filter rules in on an interface, first match wins, after the fixed rules and before the presets (R-FW-54, R-FW-55).",
				"items": map[string]any{"type": "object", "additionalProperties": false, "required": []string{"interface", "action"},
					"properties": map[string]any{
						"id":         map[string]any{"type": "string", "pattern": "^[A-Za-z0-9][A-Za-z0-9_-]{0,31}$"},
						"interface":  map[string]any{"type": []string{"string", "array"}, "items": map[string]any{"type": "string"}},
						"action":     map[string]any{"type": "string", "enum": []string{"pass", "block", "reject"}},
						"proto":      map[string]any{"type": "string", "enum": []string{"any", "tcp", "udp", "tcp/udp", "icmp", "ipv6-icmp"}, "default": "any"},
						"from":       map[string]any{"type": []string{"string", "array"}, "items": map[string]any{"type": "string"}, "default": "any"},
						"to":         map[string]any{"type": []string{"string", "array"}, "items": map[string]any{"type": "string"}, "default": "any"},
						"ports":      map[string]any{"type": []string{"string", "integer", "array"}, "items": map[string]any{"type": []string{"string", "integer"}}},
						"from_ports": map[string]any{"type": []string{"string", "integer", "array"}, "items": map[string]any{"type": []string{"string", "integer"}}},
						"log":        map[string]any{"type": "boolean", "default": false},
						"enabled":    map[string]any{"type": "boolean", "default": true},
						"comment":    map[string]any{"type": "string"},
					}}},
		},
	}
}
