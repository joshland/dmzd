// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"sort"
	"strings"
	"time"
)

// NICOutsideHold is how long a NIC must stay outside dmzd's control before AL-NET-8 fires: a DHCP client that runs for a moment does not page anyone.
const NICOutsideHold = 60 * time.Second

// NICOutsideConds returns AL-NET-8 for each NIC outside dmzd's control (R-NET-13): a physical NIC that the configuration does not name and that holds a global
// address (apply.ClassifyNICs), by NIC with its addresses. It is a problem, not a defect: it clears when the NIC is named in gateway.yml or loses its addresses,
// and it holds for as long as the NIC stays outside (owner, 2026-11-27: "a persistent alert").
func NICOutsideConds(outside map[string][]string) []Cond {
	names := make([]string, 0, len(outside))
	for n := range outside {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []Cond
	for _, n := range names {
		out = append(out, Cond{ID: "AL-NET-8", Subject: n, Class: Problem, Severity: "warning", For: NICOutsideHold, Req: "R-NET-13",
			Reason: n + " is not in the configuration but holds " + strings.Join(outside[n], ", ") + ": something other than dmzd configures it"})
	}
	return out
}

// LLDPWanConds returns AL-LINK-1 (R-LINK-14, Q-LINK-2 amendment) while the WAN sends LLDP (`wan.lldp.advertise: true`): the box names itself (hostname, chassis
// id, management address) to the upstream device. Transmission on the WAN is allowed, but never silent: it is a persistent warning that holds for as long as the
// setting does (owner, 2026-12-01) and clears when it is turned off.
func LLDPWanConds(wan string, advertise bool) []Cond {
	if !advertise {
		return nil
	}
	return []Cond{{ID: "AL-LINK-1", Subject: wan, Class: Problem, Severity: "warning", Req: "R-LINK-14",
		Reason: "this box sends LLDP on the WAN " + wan + ": it names itself (hostname, chassis id, management address) to the upstream device; set wan.lldp.advertise to false (or remove it) and apply to stop"}}
}
