// SPDX-License-Identifier: GPL-2.0-only

package validate

import "strings"

// Hints are advice lines for the validator's errors (R-VAL-452; owner, 2026-11-24): what would make an error go away, said once per kind. They
// are printed after the errors by `dmzctl validate`; the errors themselves, and their goldens, stay as they are.
func Hints(errs []string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	for _, e := range errs {
		if strings.Contains(e, "port_forwards[") && strings.Contains(e, "].to: ") && strings.Contains(e, " is outside the LAN ") {
			add("a port-forward target outside the LAN must be behind a static route (`routes`), a relay subnet (`lan[].dhcp.relay_subnets`) " +
				"or a zone's `remote_networks` (`lan[].remote_networks`, beside `address`)")
		}
	}
	return out
}
