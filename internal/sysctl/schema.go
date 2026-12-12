// SPDX-License-Identifier: GPL-2.0-only

package sysctl

import (
	"fmt"
	"sort"
	"strings"
)

func entryDoc(e Entry) string {
	return fmt.Sprintf("%s (%s)", e.Description, e.Requirement)
}

// valueSchema is the JSON Schema of one catalogue entry's value.
func valueSchema(e Entry) map[string]any {
	m := map[string]any{"description": entryDoc(e), "default": e.Default}
	switch e.Type {
	case Bool01:
		m["type"] = []any{"integer", "boolean"}
		m["minimum"], m["maximum"] = 0, 1
		m["default"] = e.Default
	case Enum:
		al := make([]any, len(e.Allowed))
		for i, a := range e.Allowed {
			al[i] = a
		}
		m["type"] = "integer"
		m["enum"] = al
	default:
		m["type"] = "integer"
		m["minimum"], m["maximum"] = e.Min, e.Max
	}
	return m
}

// SchemaFragment is the JSON Schema of the v2 `sysctl` section, generated from the catalogue (Q-CFG-4). Tuning keys are typed properties; critical keys are not
// listed (they belong under dangerous); interfaces.<name>.ipv6 has the four per-interface keys; dangerous takes any key; silence lists known keys.
func SchemaFragment() map[string]any {
	tuning := map[string]any{}
	var silence []any
	for _, e := range Catalogue {
		if e.Group == Critical || e.PerInterface() {
			continue
		}
		tuning[e.Key] = valueSchema(e)
		if e.Group == TunableWarn {
			silence = append(silence, e.Key)
		}
	}
	sort.Slice(silence, func(i, j int) bool { return silence[i].(string) < silence[j].(string) })
	ipv6 := map[string]any{}
	for _, e := range Catalogue {
		if e.IfField != "" {
			ipv6[e.IfField] = valueSchema(e)
		}
	}
	return map[string]any{
		"type":                 "object",
		"description":          "Kernel sysctl settings (Q-CFG-4). tuning and interfaces are a vetted allowlist; dangerous accepts any key; schema_version 2 only.",
		"additionalProperties": false,
		"properties": map[string]any{
			"tuning": map[string]any{
				"type": "object", "additionalProperties": false, "properties": tuning,
				"description": "Vetted tunable keys, each with a range; every catalogue key is rendered with its default when absent.",
			},
			"interfaces": map[string]any{
				"type": "object", "description": "Per interface name (a link, WAN, LAN zone or HA interface).",
				"additionalProperties": map[string]any{
					"type": "object", "additionalProperties": false,
					"properties": map[string]any{"ipv6": map[string]any{"type": "object", "additionalProperties": false, "properties": ipv6}},
				},
			},
			"dangerous": map[string]any{
				"type": "object", "additionalProperties": map[string]any{"type": []any{"integer", "boolean", "string", "number"}},
				"description": "Any key, any value, rendered last. A key that alters a core feature is a critical finding and an alert.",
			},
			"silence": map[string]any{
				"type": "array", "uniqueItems": true, "items": map[string]any{"enum": silence},
				"description": "Tunable keys whose warning is switched off.",
			},
		},
	}
}

func groupName(e Entry) string {
	switch {
	case e.Group == Critical:
		return "critical (dangerous only)"
	case e.Group == TunableWarn:
		return "tunable, warns"
	case e.PerInterface():
		return "tunable per interface"
	}
	return "tunable"
}

func rangeText(e Entry) string {
	switch e.Type {
	case Bool01:
		return "0 or 1"
	case Enum:
		s := make([]string, len(e.Allowed))
		for i, a := range e.Allowed {
			s[i] = fmt.Sprint(a)
		}
		return strings.Join(s, ", ")
	}
	return fmt.Sprintf("%d to %d", e.Min, e.Max)
}

// KeysDoc is docs/admin/SYSCTL-KEYS.md, generated from the catalogue (Q-CFG-4).
func KeysDoc() string {
	var b strings.Builder
	b.WriteString("<!-- Generated from internal/sysctl/catalogue.go by `go test ./internal/sysctl -run Generated -update`. Do not edit. -->\n\n")
	b.WriteString("# sysctl keys (schema v2, Q-CFG-4)\n\n")
	b.WriteString("Keys of the `sysctl` section of `dmzd.yml`. Tunable keys go under `sysctl.tuning` (or, per interface, `sysctl.interfaces.<name>.ipv6`); critical keys are fixed by a requirement and only `sysctl.dangerous` overrides them, which raises a critical finding. See [the design](../dev/design/sysctl-schema.md).\n\n")
	b.WriteString("| Key | Group | Type | Range | Default | Description | Requirement |\n|---|---|---|---|---|---|---|\n")
	for _, e := range Catalogue {
		typ := map[Type]string{Int: "integer", Bool01: "0/1", Enum: "enum"}[e.Type]
		key := e.Key
		if e.IfField != "" {
			key = fmt.Sprintf("%s (`interfaces.<name>.ipv6.%s`)", "`"+e.Key+"`", e.IfField)
		} else {
			key = "`" + key + "`"
		}
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d | %s | %s |\n", key, groupName(e), typ, rangeText(e), e.Default, e.Description, e.Requirement)
	}
	return b.String()
}

// HALinkSchemaFragment is the JSON Schema of `ha.link` (Q-HA-9, schema v2). The cross-field rules (vlan with kind, heartbeat_interfaces only with
// linklocal, declared names) are validation errors, not schema.
func HALinkSchemaFragment() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "How the HA pair's link is addressed (Q-HA-9); schema_version 2 only. Every pair uses the IPv6 link-local transport (Q-HA-22); there is no mode key (Q-HA-26).",
		"properties": map[string]any{
			"kind":                 map[string]any{"enum": []any{"dedicated", "vlan"}, "description": "A dedicated link or a VLAN on a shared one."},
			"vlan":                 map[string]any{"type": "integer", "minimum": 1, "maximum": 4094, "description": "Required with kind vlan, forbidden with dedicated."},
			"heartbeat_interfaces": map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string"}, "description": "Extra declared interfaces that carry the heartbeat."},
		},
	}
}

// HAPeerKeySchemaFragment is the JSON Schema of `ha.peer_key` (Q-HA-10): the peer's pair public key, a pre-seeded pin.
func HAPeerKeySchemaFragment() map[string]any {
	return map[string]any{
		"type": "string", "pattern": "^[A-Za-z0-9+/]{43}=$",
		"description": "The peer's pair public key (WireGuard form, base64 of 32 bytes): a pre-seeded pin, schema_version 2 only. It wins over the pin `dmzctl ha pair` stores.",
	}
}

// HAWitnessLeaseSchemaFragment is the JSON Schema of `ha.witness_lease` (R-SW-29, Q-LEASE-7): the lease witness's address and port, schema_version 2 only.
func HAWitnessLeaseSchemaFragment() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false, "required": []any{"address"},
		"description": "The pair's lease witness (R-SW-29, Q-LEASE-7): schema_version 2 only, with ha.wan.shared. The lease datagrams are signed with the witness key (key_file), not the sync key. dmzd-witness runs on a host both nodes reach without the WAN.",
		"properties": map[string]any{
			"address":        map[string]any{"type": "string", "description": "The witness's IPv4 or IPv6 address."},
			"port":           map[string]any{"type": "integer", "minimum": 1024, "maximum": 65535, "default": 7947, "description": "UDP port of dmzd-witness."},
			"on_unreachable": map[string]any{"enum": []any{"block", "revert"}, "default": "block", "description": "What a witness that never answers does to the pair: block failover for as long as it is silent (default), or revert to today's failover after revert_after."},
			"revert_after":   map[string]any{"type": "string", "default": "10m", "description": "With on_unreachable: revert, how long the witness may be silent before the pair reverts (1m to 24h, such as 10m)."},
			"key_file":       map[string]any{"type": "string", "description": "The witness key: its own random key, the same on both nodes and the witness, in /etc/dmz/ha (a common secret, ha-lease contract 9.7). Default /etc/dmz/ha/witness.key."},
		},
	}
}

// DoctorSchemaFragment is the JSON Schema of the `doctor` section (Q-NET-4, R-DOC-3): `mtu_target`, the addresses `dmzctl doctor` sends its internet MTU probes
// to; an empty list switches the internet probes off.
func DoctorSchemaFragment() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "Settings of `dmzctl doctor` (Q-NET-4); schema_version 2 only.",
		"properties": map[string]any{
			"mtu_target": map[string]any{
				"type": "array", "uniqueItems": true,
				"description": "Addresses (IPv4 or IPv6) the doctor's internet MTU probe pings with the DF bit set. Absent: the built-in defaults 8.8.8.8, 1.1.1.1, 2001:4860:4860::8888 and 2606:4700:4700::1111. Empty list: no internet probe. 9.9.9.9 (Quad9) is a documented suggestion, not a default.",
				"items":       map[string]any{"type": "string", "description": "an IPv4 or IPv6 unicast address"},
			},
		},
	}
}

// APISchemaFragment is the JSON Schema of the top-level `api` section (Q-API-3, R-API-14), schema version 2 only.
func APISchemaFragment() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "The API's network listener (Q-API-3, R-API-14); schema_version 2 only. Absent: no network listener (the unix socket only), unless `dmzd serve --listen` is given.",
		"properties": map[string]any{
			"listen": map[string]any{
				"type": "string", "minLength": 1,
				"description": "ADDRESS:PORT the listener binds (TLS, bearer tokens): one of a LAN's own static addresses in this document (its address, a secondary or its IPv6 address), never the WAN or a wildcard. The firewall admits the port on that LAN only. IPv6 in brackets: [fd00::1]:8443.",
			},
		},
	}
}

// TimeSchemaFragment is the JSON Schema of the top-level `time` section (Q-TIME-1, R-TIME-2), schema version 2 only. There is no `enabled`: the time
// service cannot be switched off.
func TimeSchemaFragment() map[string]any {
	host := map[string]any{"type": "string", "minLength": 1, "description": "A DNS name or an IP address."}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "The host's time service (chrony runs always; schema_version 2 only). Only the upstream list is the admin's.",
		"properties": map[string]any{
			"tz": map[string]any{"type": "string", "pattern": `^:?[A-Za-z0-9_+,.:<>/-]{1,64}$`, "default": "UTC0",
				"description": "The TZ of every service and login (R-TIME-17): a POSIX rule, a zone name or :/path. Default UTC0. /etc/localtime is left as it is. Services see a change at the next reboot; keepalived at its next restart."},
			"servers": map[string]any{"type": "array", "description": "Upstream time sources; empty or absent means the default list (a pool and time.cloudflare.com with NTS).",
				"items": map[string]any{"oneOf": []any{host, map[string]any{
					"type": "object", "additionalProperties": false, "required": []any{"host"},
					"properties": map[string]any{"host": host, "pool": map[string]any{"type": "boolean", "description": "A pool name (several servers behind one name)."},
						"nts": map[string]any{"type": "boolean", "description": "Authenticate with NTS."}},
				}}}},
		},
	}
}

// LLDPSchemaFragment is the JSON Schema of an `lldp: {enabled, advertise}` mapping (R-LINK-14, Q-LINK-2), schema version 2 only: the top-level default and
// the per-link override on wan, each lan zone and ha.interface. On the WAN `advertise: true` is allowed and warned about (AL-LINK-1).
func LLDPSchemaFragment(wan bool) map[string]any {
	adv := map[string]any{"type": "boolean", "description": "Send LLDP on this link (EmitLLDP=nearest-bridge). Default false."}
	if wan {
		adv["description"] = "Send LLDP on the WAN (EmitLLDP=nearest-bridge): the box names itself to its upstream device. Allowed, with a persistent warning (AL-LINK-1). Default false."
	}
	return map[string]any{"type": "object", "additionalProperties": false,
		"description": "networkd LLDP on a physical link (R-LINK-14); schema_version 2 only; absent means off. A link's own mapping overrides the top-level one.",
		"properties": map[string]any{
			"enabled":   map[string]any{"type": "boolean", "description": "Receive LLDP on this link (LLDP=yes), so `dmzctl status lldp` shows the neighbour. Default false."},
			"advertise": adv,
		}}
}

// LanTimeSchemaFragment is what schema version 2 adds to every `lan` zone (Q-TIME-1, R-TIME-5, R-TIME-8): ntp.enabled and dhcp.ntp_servers.
func LanTimeSchemaFragment() map[string]any {
	return map[string]any{
		"type":        "object",
		"description": "Keys added to every lan zone (the zone is one mapping, or an entry of the lan list).",
		"properties": map[string]any{
			"ntp": map[string]any{"type": "object", "additionalProperties": false,
				"description": "Whether the host serves NTP to this zone's clients (default true). Off: no UDP 123 rule and no generated DHCP option 42 for the zone.",
				"properties":  map[string]any{"enabled": map[string]any{"type": "boolean", "default": true}}},
			"remote_networks": RemoteNetworksSchemaFragment(),
			"network":         SplitNetworkSchemaFragment(),
			"dhcp": map[string]any{"type": "object", "description": "Keys added to the v1 lan.dhcp.",
				"properties": map[string]any{"ntp_servers": map[string]any{"type": "array", "minItems": 1, "items": map[string]any{"type": "string", "format": "ipv4"},
					"description": "DHCP option 42 written by hand for the zone: always handed out as given, whether or not the host serves NTP there."},
					"relay_subnets": RelaySubnetsSchemaFragment()}},
		},
	}
}
