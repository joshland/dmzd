// SPDX-License-Identifier: GPL-2.0-only

package sysctl

// HADampingSchemaFragment is the JSON Schema of `ha.damping` (R-HA-25 rule 5, R-HA-30, Q-HA-16, schema v2): per class the damper's parameters, and the
// role-change limiter. Whether a set of values can work (suppress above reuse, a max-suppress that still lets the path be suppressed) is a validation error.
func HADampingSchemaFragment() map[string]any {
	class := func(catches string) map[string]any {
		return map[string]any{
			"type": "object", "additionalProperties": false,
			"description": "Flap damping of one class of path (" + catches + "). Keys that are not set keep the class default.",
			"properties": map[string]any{
				"penalty":      map[string]any{"type": "number", "exclusiveMinimum": 0, "description": "Added to the penalty for every physical down transition (default 1000)."},
				"suppress":     map[string]any{"type": "number", "exclusiveMinimum": 0, "description": "At or above this penalty the path is held not-up for decisions (default 2000)."},
				"reuse":        map[string]any{"type": "number", "exclusiveMinimum": 0, "description": "A suppressed path is released when the penalty has decayed to this (default 1000)."},
				"half_life":    map[string]any{"type": "integer", "minimum": 1, "maximum": 86400, "description": "Seconds in which the penalty halves. Steady state is 1000*f/(1-f) with f = 2^(-period/half_life): the path is suppressed when it drops about once per half-life or faster."},
				"hold_up":      map[string]any{"type": "integer", "minimum": 0, "maximum": 86400, "description": "Seconds a path must stay up before it counts as up at all."},
				"max_suppress": map[string]any{"type": "integer", "minimum": 0, "maximum": 86400, "description": "The longest a suppression lasts, in seconds; 0 or unset means four half-lives."},
			},
		}
	}
	return map[string]any{
		"type": "object", "additionalProperties": false,
		"description": "The HA guard's flap damping and role-change limit (R-HA-25, R-HA-30, Q-HA-16); schema_version 2 only. Defaults per class: heartbeat 10 s half-life, 3 s hold-up; ha_link 15 s, 5 s; overlay 20 s, 5 s; wan 30 s, 10 s.",
		"properties": map[string]any{
			"heartbeat": class("a link-local heartbeat path or the peer's LAN address"),
			"ha_link":   class("the HA link"),
			"overlay":   class("the HA overlay"),
			"wan":       class("a WAN link"),
			"pivot_min_interval": map[string]any{"type": "integer", "minimum": 0, "maximum": 300, "default": 5,
				"description": "Whole seconds a WAN pivot waits after the previous one before it runs, and then acts on the keepalived state of that moment (R-HA-25 rule 8); 0 switches the limit off. Shared WAN only."},
			"role_limit": map[string]any{
				"type": "object", "additionalProperties": false,
				"description": "After this many role changes within the window the node raises AL-HA-30 and stops initiating takeback for the cool-down or until `dmzctl ha rate-reset`.",
				"properties": map[string]any{
					"changes":  map[string]any{"type": "integer", "minimum": 1, "maximum": 1000, "description": "Role changes in the window that trip the limit (default 4)."},
					"window":   map[string]any{"type": "integer", "minimum": 1, "maximum": 604800, "description": "The sliding window in seconds (default 600)."},
					"cooldown": map[string]any{"type": "integer", "minimum": 1, "maximum": 604800, "description": "How long a trip lasts without an operator reset, in seconds (default 1800)."},
				},
			},
		},
	}
}
