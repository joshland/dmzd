// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// SyncSchemaFragment is the JSON Schema of the top-level `sync` section (R-HA-57, Q-HA-56) for schema_v2.json. The category names are checked by the
// validator (validate.SyncCategories), which knows the sections of dmzd.yml.
func SyncSchemaFragment() map[string]any {
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "The HA sync block (R-HA-57, Q-HA-56); schema_version 2 only. `block` names the categories this node neither sends to nor takes from its HA peer: a top-level section of dmzd.yml, `tokens`, `keys`, `zones`, or `all` alone. `reason` is required with a block. The section itself is never copied to the peer; a block on either node wins, and one that stands longer than 7 days raises AL-HA-32 (info).",
		"properties": map[string]any{
			"block":  map[string]any{"type": "array", "uniqueItems": true, "items": map[string]any{"type": "string"}},
			"reason": map[string]any{"type": "string"},
		},
	}
}
