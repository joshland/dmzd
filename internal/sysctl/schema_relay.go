// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// RelaySubnetsSchemaFragment is lan[].dhcp.relay_subnets (Q-DHCP-2, R-DHCP-10): remote subnets served through a DHCP relay (schema version 2 only).
func RelaySubnetsSchemaFragment() map[string]any {
	ips := map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string", "format": "ipv4"}}
	return map[string]any{
		"type": "array", "minItems": 1, "maxItems": 4096,
		"description": "Remote subnets whose clients reach Kea through a DHCP relay on this zone's network (giaddr inside the subnet). Each gets a Kea subnet and a static route back via the relay.",
		"items": map[string]any{
			"type": "object", "additionalProperties": false, "required": []any{"subnet", "range", "via"},
			"properties": map[string]any{
				"subnet":  map[string]any{"type": "string", "description": "A canonical IPv4 network, /8 to /30, not overlapping any zone, the WAN, the HA addresses, a route or another relay subnet."},
				"range":   map[string]any{"type": "string", "description": "\"<first> - <last>\", inside the subnet."},
				"via":     map[string]any{"type": "string", "format": "ipv4", "description": "The relay's address on the zone's network: the next hop of the route back to the subnet."},
				"gateway": map[string]any{"type": "string", "format": "ipv4", "description": "The router handed to the clients (option 3); default the subnet's first address."},
				"options": map[string]any{"type": "object", "additionalProperties": false, "properties": map[string]any{
					"dns_servers": ips, "ntp_servers": ips,
					"domain": map[string]any{"type": "string", "minLength": 1},
				}, "description": "Replace the zone's options 6, 42 and 15 for this subnet."},
			},
		},
	}
}
