// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// HASplitSchemaFragment is ha.mode and ha.slices (R-SPLIT-1 to R-SPLIT-3, Q-HA-48; schema 2 only): split-ha, a live VIP slice on each node. The cross-field rules (a VIP in its
// zone's network, no VIP twice, every node owns a slice, ranges inside the zone's DHCP range) are the validator's.
func HASplitSchemaFragment() map[string]any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	return map[string]any{
		"mode": map[string]any{"type": "string", "enum": []any{"active-standby", "split"}, "default": "active-standby",
			"description": "active-standby (the default: one node carries the VIPs) or split (split-ha: every node carries its own slice of VIPs and each takes the other's when it fails; ha.slices instead of ha.vip)."},
		"slices": map[string]any{
			"type": "array", "minItems": 2, "maxItems": 8,
			"description": "split-ha slices (ha.mode split): the unit of failover. Each is a VIP in every LAN zone (and optionally on the WAN) carried by one node, the owner, while both are up.",
			"items": map[string]any{
				"type": "object", "additionalProperties": false, "required": []any{"name", "owner", "lan"},
				"properties": map[string]any{
					"name":  map[string]any{"type": "string", "pattern": "^[a-z][a-z0-9-]{0,14}$", "description": "The slice's name."},
					"owner": map[string]any{"type": "string", "enum": []any{"primary", "secondary"}, "description": "The node that carries the slice when both nodes are up."},
					"lan": map[string]any{"type": "object", "minProperties": 1, "additionalProperties": map[string]any{"type": "string"},
						"description": "The slice's VIP (address with prefix) in each LAN zone, by the zone's name: the gateway its clients are given."},
					"wan": str("The slice's WAN VIP (address with prefix), on every slice or on none: its clients' source address toward the ISP."),
					"ranges": map[string]any{"type": "object", "additionalProperties": map[string]any{"type": "string"},
						"description": "The slice's pool in each DHCP zone, \"<first> - <last>\", inside the zone's lan.dhcp.range: clients leased from it get this slice's VIP as router."},
					"reservations": map[string]any{"type": "array", "items": map[string]any{"type": "string", "format": "ipv4"},
						"description": "Addresses of lan.dhcp.reservations entries whose router is this slice's VIP (a reservation inside the slice's range needs no entry)."},
				},
			},
		},
	}
}
