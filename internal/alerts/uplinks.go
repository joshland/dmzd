// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"strings"
)

// Uplink is one multi-WAN member as the selector sees it (R-MWAN-8).
type Uplink struct {
	Name   string
	Index  int // 0 is the WAN
	Tier   int
	Down   bool
	Active bool
}

// MultiWANConds returns the multi-WAN alerts (R-MWAN-8): AL-MWAN-1 for each member that is down, AL-MWAN-2 when no member is up, so new connections are
// sent to the lowest tier although it does not answer, and AL-MWAN-3 while new connections leave by a tier above the lowest one configured. The selector's own hold (down_after) has already passed, so neither is held again.
func MultiWANConds(ms []Uplink) []Cond {
	if len(ms) == 0 {
		return nil
	}
	var out []Cond
	var down, active []string
	lowest, activeTier := ms[0].Tier, 0
	for _, m := range ms {
		lowest = min(lowest, m.Tier)
		if m.Active {
			active, activeTier = append(active, m.Name), m.Tier
		}
	}
	for _, m := range ms {
		if !m.Down {
			continue
		}
		down = append(down, m.Name)
		what := "the uplink"
		if m.Index == 0 {
			what = "the WAN"
		}
		out = append(out, Cond{ID: "AL-MWAN-1", Subject: m.Name, Class: Problem, Severity: "warning", Req: "R-MWAN-8",
			Reason: fmt.Sprintf("%s %s does not answer its check (or has no carrier): new connections leave by the other members. "+
				"dmzctl status uplinks shows the targets and the round trips; look at the modem and the provider", what, m.Name)})
	}
	if len(down) == len(ms) {
		out = append(out, Cond{ID: "AL-MWAN-2", Subject: "uplinks", Class: Problem, Severity: "critical", Req: "R-MWAN-8",
			Reason: fmt.Sprintf("no uplink answers (%s): no internet through this node. New connections still go to the lowest tier", strings.Join(down, ", "))})
	}
	if len(active) > 0 && activeTier > lowest && len(down) < len(ms) {
		out = append(out, Cond{ID: "AL-MWAN-3", Subject: "uplinks", Class: Problem, Severity: "warning", Req: "R-MWAN-8",
			Reason: fmt.Sprintf("new connections leave by tier %d (%s), not the first tier %d: it is down. "+
				"Traffic may be metered or slower; it returns by itself after up_after once the first tier answers", activeTier, strings.Join(active, ", "), lowest)})
	}
	return out
}
