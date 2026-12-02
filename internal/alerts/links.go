// SPDX-License-Identifier: GPL-2.0-only

package alerts

import "strings"

// LinkConds returns AL-HA-19 and AL-HA-24 from the guard's status (R-HA-41, contract ha-lease 9.14): phase and reason are the guard's, alarm its `link_alarm`.
//
//   - AL-HA-19 (warning): this node gave the active role up because one of its links failed and the peer was fit; it clears when the guard leaves that phase.
//   - AL-HA-24 (critical): a link failed and no failover can help (two or more links down on the holder, or one link down and the peer not fit); the text is the guard's.
func LinkConds(phase, reason, alarm string) []Cond {
	var out []Cond
	if phase == "yield" && strings.HasPrefix(reason, "link failover:") {
		out = append(out, Cond{ID: "AL-HA-19", Class: Problem, Severity: "warning", Req: "R-HA-41",
			Reason: "this node gave the active role up because a link failed and the peer was fit (" + reason + "): repair the link; the node does not take the role back for 120 s and not while a link is down"})
	}
	if alarm != "" {
		out = append(out, Cond{ID: "AL-HA-24", Class: Problem, Severity: "critical", Req: "R-HA-41",
			Reason: alarm + ": repair the failed link(s); a failover cannot help while this holds"})
	}
	return out
}
