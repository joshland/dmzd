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

// RemoteNetworksSchemaFragment is lan[].remote_networks (Q-FW-13, R-NAT-7): networks behind a router on the zone, declared (schema version 2 only).
func RemoteNetworksSchemaFragment() map[string]any {
	list := func(desc string) map[string]any {
		return map[string]any{
			"type": "array", "minItems": 1, "maxItems": 256,
			"description": desc,
			"items":       map[string]any{"type": "string", "description": "A canonical IPv4 network, /8 to /32, not overlapping any zone, the WAN, the HA addresses, a route, a relay subnet or another remote network."},
		}
	}
	allow := list("Networks behind a router on this zone, learned over BGP or OSPF or held by a router the zone's clients reach (schema 2, R-NAT-7, Q-FW-13). Their clients are served like the zone's own: " +
		"translated to the WAN (the masquerade source set), allowed to ask the resolver and the time service, legal sources on the zone, and a port forward or a SNAT may name a host or subnet on them. " +
		"Declared, never learned: the list is the firewall's policy, and a prefix a router announces that is not on it is not translated. Static routes and relay subnets of the zone count the same without being listed here.")
	return map[string]any{
		"oneOf": []any{
			allow,
			map[string]any{
				"type": "object", "additionalProperties": false, "required": []any{"allow"},
				"description": "The mapping form (R-RTG-15, Q-RTG-7): allow is the list above; deny is never believed from BGP and beats allow at any prefix length; learn: bgp says the zone's routes come from BGP. A BGP neighbor on this zone is bound to allow minus deny and can only narrow it (accept:).",
				"properties": map[string]any{
					"allow": allow,
					"deny":  list("Networks a BGP neighbor of this zone is never believed for, whatever allow says (R-RTG-15)."),
					"learn": map[string]any{"enum": []any{"bgp"}, "description": "The zone's remote networks are learned from BGP (needs routing.bgp.enabled)."},
				},
			},
		},
	}
}
