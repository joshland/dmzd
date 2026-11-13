// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// haDampingSettings is ha.damping as the guard's settings file carries it (R-HA-25 rule 5, R-HA-30): every class with the values in force (the document's keys
// over the class defaults) and the role limit. The file is read by nobody at run time; it changes when a damping parameter changes, so that the apply reloads
// the guard, which reads gateway.yml itself (R-SW-22). nil, and no key in the file, while ha.damping is absent: a pair that sets nothing renders the file it did.
func haDampingSettings(d *model.HaDamping) map[string]any {
	if d == nil {
		return nil
	}
	f := func(v float64) string { return strconv.FormatFloat(v, 'g', -1, 64) }
	out := map[string]any{}
	for _, c := range model.DampingClasses {
		p := d.Classes[c]
		out[string(c)] = map[string]any{
			"penalty": f(p.Penalty), "suppress": f(p.Suppress), "reuse": f(p.Reuse),
			"half_life": int64(p.HalfLife.Seconds()), "hold_up": int64(p.HoldUp.Seconds()), "max_suppress": int64(p.MaxSuppress.Seconds()),
		}
	}
	out["pivot_min_interval"] = (*model.Ha)(nil).PivotMin()
	if d.PivotMinInterval != nil {
		out["pivot_min_interval"] = *d.PivotMinInterval
	}
	out["role_limit"] = map[string]any{"changes": d.Limiter.N, "window": int64(d.Limiter.Window.Seconds()), "cooldown": int64(d.Limiter.Cooldown.Seconds())}
	return out
}
