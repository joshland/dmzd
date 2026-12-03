// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// WanMonitorSchemaFragment is wan.monitor, the optional uplink pinger (R-ALERT-14, Q-NET-8).
func WanMonitorSchemaFragment() map[string]any {
	return map[string]any{
		"additionalProperties": false,
		"description":          "An optional ICMP pinger of the uplink (R-ALERT-14, Q-NET-8); schema_version 2 only; absent or enabled false means off. AL-WAN-4 fires when all targets stay silent for down_after.",
		"properties": map[string]any{
			"down_after": map[string]any{
				"default":     "60s",
				"description": "All targets silent this long raises AL-WAN-4; 10s to 1h and at least twice the interval.",
				"type":        "string",
			},
			"enabled": map[string]any{
				"default":     false,
				"description": "Turn the pinger on.",
				"type":        "boolean",
			},
			"interval": map[string]any{
				"default":     "5s",
				"description": "Time between probe rounds, 2s to 5m.",
				"type":        "string",
			},
			"targets": map[string]any{
				"default":     []any{"gateway"},
				"description": "gateway (the default route's gateway on the WAN), dhcp_dns (the DNS servers of the WAN lease), public (1.1.1.1 and 8.8.8.8) or an IPv4 address.",
				"items": map[string]any{
					"type": "string",
				},
				"maxItems":    8,
				"minItems":    1,
				"type":        "array",
				"uniqueItems": true,
			},
		},
		"type": "object",
	}
}
