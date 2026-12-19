// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// checkSchema is a multi-WAN member's `check` (R-MWAN-2).
func checkSchema() map[string]any {
	str := func(def, desc string) map[string]any {
		return map[string]any{"type": "string", "default": def, "description": desc}
	}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "The member's health check (R-MWAN-2): one ICMP echo per target every interval, in-process, through the member's own table.",
		"properties": map[string]any{
			"targets": map[string]any{"type": "array", "minItems": 1, "maxItems": 8, "uniqueItems": true, "items": map[string]any{"type": "string"}, "default": []any{"gateway"},
				"description": "gateway (the member's gateway), dhcp_dns, public (1.1.1.1 and 8.8.8.8) or an IPv4 address."},
			"interval":   str("1s", "Between probes, 200ms to 1m."),
			"down_after": str("5s", "No answer from any target this long takes the member down; at least twice the interval."),
			"up_after":   str("30s", "Answers this long bring a down member back; at least down_after."),
		},
	}
}

// UplinksSchemaFragment is the JSON Schema of the top-level `uplinks` list (R-MWAN-1, Q-RT-3); schema_version 2 only, node.yml.
func UplinksSchemaFragment() map[string]any {
	return map[string]any{
		"type": "array", "minItems": 1, "maxItems": 14,
		"description": "Further WANs beside wan (R-MWAN-1, Q-RT-3): each has its own routing table and mark; new connections take the lowest tier with a member up. Not with ha, wan.mode bird or performance.flowtable.",
		"items": map[string]any{
			"type": "object", "additionalProperties": false, "required": []string{"address"},
			"properties": map[string]any{
				"name":         map[string]any{"type": "string", "description": "The interface name (with match); not with link."},
				"match":        map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{"mac": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}}},
				"link":         map[string]any{"type": "string", "description": "A declared link (links:) that carries the uplink."},
				"address":      map[string]any{"type": "string", "description": "dhcp or a static CIDR4."},
				"gateway":      map[string]any{"type": "string", "description": "The next hop, inside the address's network; static only."},
				"tier":         map[string]any{"type": "integer", "minimum": 1, "maximum": 9, "default": 2, "description": "1 is used first; members of one tier share the load by client."},
				"check":        checkSchema(),
				"dhcp_servers": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}},
			},
		},
	}
}

// WanMemberSchemaFragment are the keys multi-WAN adds to wan (R-MWAN-1): only in a document with uplinks.
func WanMemberSchemaFragment() map[string]any {
	return map[string]any{
		"tier":  map[string]any{"type": "integer", "minimum": 1, "maximum": 9, "default": 1, "description": "The WAN's tier as a multi-WAN member (only with uplinks)."},
		"check": checkSchema(),
	}
}
