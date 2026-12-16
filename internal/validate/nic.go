// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/nicfeat"
)

// checkNIC validates a `nic:` block (Q-LINK-5, R-NET-16): the fixed list of features, each true or false, and `ring: {rx, tx}`, integers 1-65536.
func (r *run) checkNIC(path string, v any) {
	d, ok := v.(dict)
	if !ok {
		r.err(path, "must be a mapping of NIC features (gro: false, ...)")
		return
	}
	var names []string
	for _, f := range nicfeat.List {
		names = append(names, f.Key)
	}
	for _, k := range d.Keys() {
		key := pystr(k)
		switch {
		case key == "ring":
			rd, ok := get(d, "ring").(dict)
			if !ok {
				r.err(path+".ring", "must be a mapping {rx: N, tx: N}")
				continue
			}
			for _, rk := range rd.Keys() {
				switch pystr(rk) {
				case "rx", "tx":
					if !intIn(get(rd, pystr(rk)), 1, 65536) {
						r.err(path+".ring."+pystr(rk), "must be an integer 1-65536 (ring entries)")
					}
				default:
					r.err(path+".ring."+pystr(rk), "unknown key (rx or tx)")
				}
			}
		case inKeys(names, k):
			if !isBool(get(d, key)) {
				r.err(path+"."+key, "must be true or false")
			}
		default:
			r.err(path+"."+key, "unknown NIC feature (one of "+strings.Join(names, ", ")+", ring)")
		}
	}
}
