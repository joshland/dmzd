// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"fmt"
	"math/big"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
)

// The `ha.damping` section (schema v2; R-HA-25 rule 5, R-HA-30, Q-HA-16): the guard's flap-damping parameters per class and the role-change limiter's.
//
//	ha.damping.<class>.penalty | suppress | reuse   numbers above 0: the penalty per physical down, the suppress and the reuse threshold
//	ha.damping.<class>.half_life | hold_up | max_suppress   whole seconds (half_life at least 1; max_suppress 0 means four half-lives)
//	ha.damping.pivot_min_interval   whole seconds between two WAN pivots (default 5; 0 off)
//	ha.damping.role_limit.changes | window | cooldown   N changes within window seconds trip the limit for cooldown seconds
//
// <class> is heartbeat, ha_link, overlay or wan. A key that is not set keeps the class default (damp.Defaults), and the resulting set has to be able to work
// (damp.Params.Validate): a refusal here is what keeps the guard from running parameters it would reject at start.

var dampClassKeys = []string{"penalty", "suppress", "reuse", "half_life", "hold_up", "max_suppress"}

// dampNum is a number above 0 given as an integer or a float (a boolean is not a number here).
func dampNum(v any) (float64, bool) {
	if _, isBool := v.(bool); isBool {
		return 0, false
	}
	f, ok := numOf(v)
	return f, ok && f > 0
}

// dampSecs is a whole number of seconds within lo..hi as a duration.
func dampSecs(v any, lo, hi int64) (time.Duration, bool) {
	if !intIn(v, lo, hi) {
		return 0, false
	}
	n, _ := asBig(v)
	return time.Duration(new(big.Int).Set(n).Int64()) * time.Second, true
}

// checkHADamping validates ha.damping; h is the ha mapping, which has the key.
func checkHADamping(cfg, h dict) []string {
	var errs []string
	err := func(path, text string) { errs = append(errs, "ha.damping"+path+": "+text) }
	d, ok := get(h, "damping").(dict)
	if !ok {
		return []string{"ha.damping: must be a mapping"}
	}
	if n, _ := get(cfg, "schema_version").(int64); n != 2 {
		err("", "needs schema_version: 2 (Q-HA-16)")
	}
	if !truthy(get(h, "enabled")) {
		err("", "needs ha.enabled: true (Q-HA-16)")
	}
	known := map[string]bool{"role_limit": true, "pivot_min_interval": true}
	for _, c := range []damp.Class{damp.ClassHeartbeat, damp.ClassHALink, damp.ClassOverlay, damp.ClassWAN} {
		known[string(c)] = true
	}
	for _, k := range d.Keys() {
		if s, _ := k.(string); !known[s] {
			err("."+pystr(k), "unknown key (the classes are heartbeat, ha_link, overlay and wan; the limiter is role_limit)")
		}
	}
	for _, c := range []damp.Class{damp.ClassHeartbeat, damp.ClassHALink, damp.ClassOverlay, damp.ClassWAN} {
		if !has(d, string(c)) {
			continue
		}
		cd, ok := get(d, string(c)).(dict)
		if !ok {
			err("."+string(c), "must be a mapping")
			continue
		}
		var o damp.Override
		bad := false
		for _, k := range cd.Keys() {
			if !inKeys(dampClassKeys, k) {
				err("."+string(c)+"."+pystr(k), "unknown key")
				bad = true
			}
		}
		numKey := func(k string, dst **float64) {
			if !has(cd, k) {
				return
			}
			if f, ok := dampNum(get(cd, k)); ok {
				*dst = &f
			} else {
				err("."+string(c)+"."+k, "must be a number above 0")
				bad = true
			}
		}
		secKey := func(k string, lo int64, dst **time.Duration) {
			if !has(cd, k) {
				return
			}
			if v, ok := dampSecs(get(cd, k), lo, 86400); ok {
				*dst = &v
			} else {
				err("."+string(c)+"."+k, fmt.Sprintf("must be a whole number of seconds, %d to 86400", lo))
				bad = true
			}
		}
		numKey("penalty", &o.Penalty)
		numKey("suppress", &o.Suppress)
		numKey("reuse", &o.Reuse)
		secKey("half_life", 1, &o.HalfLife)
		secKey("hold_up", 0, &o.HoldUp)
		secKey("max_suppress", 0, &o.MaxSuppress)
		if !bad {
			if e := damp.Defaults(c).With(o).Validate(); e != nil {
				err("."+string(c), e.Error()+" (R-HA-25)")
			}
		}
	}
	if has(d, "pivot_min_interval") && !intIn(get(d, "pivot_min_interval"), 0, 300) {
		err(".pivot_min_interval", "must be a whole number of seconds, 0 to 300 (0 switches the limit off; R-HA-25 rule 8)")
	}
	if has(d, "role_limit") {
		ld, ok := get(d, "role_limit").(dict)
		if !ok {
			err(".role_limit", "must be a mapping")
			return errs
		}
		var o damp.LimiterOverride
		bad := false
		for _, k := range ld.Keys() {
			if !inKeys([]string{"changes", "window", "cooldown"}, k) {
				err(".role_limit."+pystr(k), "unknown key")
				bad = true
			}
		}
		if has(ld, "changes") {
			if intIn(get(ld, "changes"), 1, 1000) {
				n, _ := asBig(get(ld, "changes"))
				v := int(n.Int64())
				o.N = &v
			} else {
				err(".role_limit.changes", "must be a whole number, 1 to 1000")
				bad = true
			}
		}
		for _, k := range []string{"window", "cooldown"} {
			if !has(ld, k) {
				continue
			}
			v, ok := dampSecs(get(ld, k), 1, 7*86400)
			if !ok {
				err(".role_limit."+k, "must be a whole number of seconds, 1 to 604800")
				bad = true
				continue
			}
			if k == "window" {
				o.Window = &v
			} else {
				o.Cooldown = &v
			}
		}
		if !bad {
			if e := damp.DefaultLimiter().With(o).Validate(); e != nil {
				err(".role_limit", e.Error()+" (R-HA-30)")
			}
		}
	}
	return errs
}
