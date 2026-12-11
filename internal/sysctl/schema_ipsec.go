// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// IPsecSchemaFragment is the top-level `ipsec` section (schema 2; R-IPSEC-3, Q-VPN-2, Q-VPN-3 option A): route-based IPsec tunnels delivered into a namespace.
func IPsecSchemaFragment() map[string]any {
	str := func(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
	netList := func(desc string) map[string]any {
		return map[string]any{"type": "array", "minItems": 1, "uniqueItems": true, "description": desc, "items": map[string]any{"type": "string"}}
	}
	proposals := func(desc string) map[string]any {
		return map[string]any{"description": desc, "oneOf": []any{
			map[string]any{"type": "string"},
			map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string"}},
		}}
	}
	tunnel := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"description":          "One route-based IPsec tunnel (strongSwan, an XFRM interface, delivered into a namespace).",
		"required":             []any{"name", "peer", "auth", "local_networks", "peer_networks"},
		"properties": map[string]any{
			"name":           str("Unique; lowercase letters, digits and hyphen, at most 10 characters (the XFRM interface is xfrm-<name>)."),
			"peer":           str("The peer's address or DNS name."),
			"local":          map[string]any{"enum": []any{"node", "vip", "wan"}, "default": "node", "description": "The local endpoint: the node's own address, the VIP (needs ha), or the shared WAN address (needs ha.wan.shared)."},
			"local_id":       str("IKE local identity; default: the local address."),
			"remote_id":      str("IKE remote identity; default: the peer address."),
			"auth":           map[string]any{"type": "object", "additionalProperties": false, "description": "Either psk_file, or cert, key and ca; file paths only, never an inline secret.", "properties": map[string]any{"psk_file": str("Absolute path of the pre-shared key file."), "cert": str("Absolute path of the certificate."), "key": str("Absolute path of the private key."), "ca": str("Absolute path of the CA.")}},
			"ike":            proposals("IKE proposals; default aes256gcm16-prfsha384-ecp384."),
			"esp":            proposals("ESP proposals; default aes256gcm16."),
			"weak_override":  str("Names a weak suite on purpose; raises a warning."),
			"unique":         map[string]any{"enum": []any{"no", "never", "keep", "replace"}, "default": "no", "description": "What charon does with a second IKE SA for the same peer identity (R-IPSEC-27): no (replace only on INITIAL_CONTACT), never, keep (refuse the new one), replace (delete the old one)."},
			"initiate":       map[string]any{"type": "boolean", "default": true, "description": "This end starts the tunnel (R-IPSEC-26). Set false on one end when both ends are dmzd, so one IKE SA carries the tunnel; that end then waits for the peer, and its traffic toward the peer triggers a start."},
			"local_networks": netList("IPv4 networks this side sends into the tunnel."),
			"peer_networks":  netList("IPv4 networks behind the peer; may not overlap another tunnel's in the same namespace."),
			"namespace":      str("The vpn namespace the tunnel is delivered into; created when it does not exist."),
			"inbound": map[string]any{"type": "object", "additionalProperties": false, "description": "What the LAN may send to the peer's networks (the inbound policy of a WireGuard site, R-VPN-16): default and rules with from:.",
				"properties": map[string]any{"default": map[string]any{"enum": []any{"allow", "deny"}}, "rules": map[string]any{"type": "array"}}},
			"outbound": map[string]any{"type": "object", "additionalProperties": false, "description": "What the peer's networks may reach (the policy default and rules of a WireGuard site, R-VPN-16): default (deny) and rules with to: (Q-VPN-4 c).",
				"properties": map[string]any{"default": map[string]any{"enum": []any{"allow", "deny"}}, "rules": map[string]any{"type": "array"}}},
		},
	}
	return map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"description":          "IPsec tunnels (schema_version 2 only; R-IPSEC-3, Q-VPN-3). Top level, not under vpn (whose keys are namespace names).",
		"properties": map[string]any{
			"tunnels": map[string]any{"type": "array", "items": tunnel},
		},
	}
}
