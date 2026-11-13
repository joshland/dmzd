// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
)

// HaDamping is ha.damping (R-HA-25 rule 5, R-HA-30, Q-HA-16; schema v2): the guard's flap-damping parameters per class and the role-change limiter's, each key
// that the document sets laid over the class default (damp.Defaults, damp.DefaultLimiter). nil when ha.damping is absent: the guard then runs the defaults.
type HaDamping struct {
	Classes map[damp.Class]damp.Params
	Limiter damp.LimiterParams
	// PivotMinInterval is ha.damping.pivot_min_interval in seconds (R-HA-25 rule 8); nil when not set (DefaultPivotMinInterval).
	PivotMinInterval *int64
}

// DefaultPivotMinInterval is the minimum number of seconds between two runs of the WAN pivot (R-HA-25 rule 8): long enough to fold the flip and flip back of one
// flap into one pivot, short enough that the WAN of a real failover is never kept waiting for it (the loss limit of the rig is 30 s).
const DefaultPivotMinInterval = 5

// PivotMin is the minimum interval between WAN pivots in seconds; 0 switches the limit off.
func (h *Ha) PivotMin() int64 {
	if h != nil && h.Damping != nil && h.Damping.PivotMinInterval != nil {
		return *h.Damping.PivotMinInterval
	}
	return DefaultPivotMinInterval
}

// DampingClasses are the class names of ha.damping, in the order the documentation lists them.
var DampingClasses = []damp.Class{damp.ClassHeartbeat, damp.ClassHALink, damp.ClassOverlay, damp.ClassWAN}

func secs(d dict, k string) *time.Duration {
	if !has(d, k) {
		return nil
	}
	v := time.Duration(i64(get(d, k))) * time.Second
	return &v
}

func num(d dict, k string) *float64 {
	if !has(d, k) {
		return nil
	}
	v := f64(get(d, k))
	return &v
}

// resolveHaDamping reads ha.damping; nil when absent or empty. The validator has checked the shape and that every resulting set can work.
func resolveHaDamping(h dict) *HaDamping {
	d, ok := get(h, "damping").(dict)
	if !ok || len(d.Keys()) == 0 {
		return nil
	}
	out := &HaDamping{Classes: map[damp.Class]damp.Params{}, Limiter: damp.DefaultLimiter()}
	for _, c := range DampingClasses {
		p := damp.Defaults(c)
		if cd, ok := get(d, string(c)).(dict); ok {
			p = p.With(damp.Override{Penalty: num(cd, "penalty"), Suppress: num(cd, "suppress"), Reuse: num(cd, "reuse"),
				HalfLife: secs(cd, "half_life"), HoldUp: secs(cd, "hold_up"), MaxSuppress: secs(cd, "max_suppress")})
		}
		out.Classes[c] = p
	}
	if ld, ok := get(d, "role_limit").(dict); ok {
		var n *int
		if has(ld, "changes") {
			v := int(i64(get(ld, "changes")))
			n = &v
		}
		out.Limiter = out.Limiter.With(damp.LimiterOverride{N: n, Window: secs(ld, "window"), Cooldown: secs(ld, "cooldown")})
	}
	if has(d, "pivot_min_interval") {
		v := i64(get(d, "pivot_min_interval"))
		out.PivotMinInterval = &v
	}
	return out
}

// f64 is a validated number (an integer or a float) as float64.
func f64(v any) float64 {
	if f, ok := v.(float64); ok {
		return f
	}
	return float64(i64(v))
}
