// SPDX-License-Identifier: GPL-2.0-only

package validate

import "fmt"

// checkLLDP validates the `lldp` keys (R-LINK-14, Q-LINK-2): top-level `lldp: {enabled, advertise}` and the same mapping on wan, each lan zone and
// ha.interface. It is a schema 2 key; `advertise: true` is refused on the WAN (a gateway does not name itself to its upstream), and `advertise`
// without receiving is allowed (a link may send and not listen).
func checkLLDP(cfg dict) []string {
	r := &run{cfg: cfg}
	check := func(path string, owner dict, wan bool) {
		if !has(owner, "lldp") {
			return
		}
		if !r.v2() {
			r.err(path, "needs schema_version: 2 (R-LINK-14)")
			return
		}
		d, ok := get(owner, "lldp").(dict)
		if !ok {
			r.err(path, "must be a mapping")
			return
		}
		r.unknown(path, d, []string{"enabled", "advertise"})
		for _, k := range []string{"enabled", "advertise"} {
			if has(d, k) && !isBool(get(d, k)) {
				r.err(path+"."+k, "must be true or false")
			}
		}
		if wan && truthy(get(d, "advertise")) {
			r.err(path+".advertise", "is refused on the WAN: dmzd does not announce itself to the upstream (R-LINK-14)")
		}
	}
	check("lldp", cfg, false)
	if w, ok := get(cfg, "wan").(dict); ok {
		check("wan.lldp", w, true)
	}
	switch l := get(cfg, "lan").(type) {
	case dict:
		check("lan.lldp", l, false)
	case []any:
		for i, e := range l {
			if d, ok := e.(dict); ok {
				check(fmt.Sprintf("lan[%d].lldp", i), d, false)
			}
		}
	}
	if h, ok := get(cfg, "ha").(dict); ok {
		if hi, ok := get(h, "interface").(dict); ok {
			check("ha.interface.lldp", hi, false)
		}
	}
	return r.errs
}
