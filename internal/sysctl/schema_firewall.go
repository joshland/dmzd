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
		},
	}
}
