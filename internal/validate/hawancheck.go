// SPDX-License-Identifier: GPL-2.0-only

package validate

// checkHAWanCheck validates ha.wan_check (Q-HA-34, R-HA-3, R-HA-25 gap (c)):
//
//	ha.wan_check.fall   whole number 1..10: consecutive failed WAN gateway checks before the WAN counts as down (default 3)
//
// h is the ha mapping, which has the key.
func checkHAWanCheck(h dict) []string {
	w, ok := get(h, "wan_check").(dict)
	if !ok {
		return []string{"ha.wan_check: must be a mapping"}
	}
	var errs []string
	if !truthy(get(h, "enabled")) {
		errs = append(errs, "ha.wan_check: needs ha.enabled: true (Q-HA-34)")
	}
	for _, k := range w.Keys() {
		if s, _ := k.(string); s != "fall" {
			errs = append(errs, "ha.wan_check."+pystr(k)+": unknown key (the key is fall)")
		}
	}
	if has(w, "fall") && !intIn(get(w, "fall"), 1, 10) {
		errs = append(errs, "ha.wan_check.fall: must be a whole number from 1 to 10 (consecutive failed gateway checks)")
	}
	return errs
}
