// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"encoding/json"
	"strings"
)

// GuardConds reads the guard's status file (/run/dmz/ha.guard, JSON) and returns the conditions it carries: AL-WIT-1 and AL-WIT-2 from the `witness` object (R-SW-29),
// AL-WIT-5 for a node the lease fenced, AL-HA-19 and AL-HA-24 from the links (R-HA-41), AL-HA-18 for the peer's death knell (R-HA-42). The alert engine and `dmzctl doctor` both call it, so the two cannot disagree.
// A status that is not JSON, or that has none of these keys (a pair without a witness or link fitness), gives nothing.
func GuardConds(status []byte) []Cond {
	var j struct {
		Phase     string  `json:"phase"`
		Reason    string  `json:"reason"`
		VRRP      *string `json:"vrrp"`
		LinkAlarm *string `json:"link_alarm"`
		PeerBye   *struct {
			Role string `json:"role"`
			Why  string `json:"why"`
		} `json:"peer_bye"`
		Witness   *struct {
			State  string  `json:"state"`
			Cause  string  `json:"cause"`
			SinceS float64 `json:"since_s"`
		} `json:"witness"`
	}
	if json.Unmarshal(status, &j) != nil {
		return nil
	}
	var out []Cond
	if w := j.Witness; w != nil {
		active := j.VRRP != nil && *j.VRRP == "MASTER"
		out = append(out, WitnessConds(WitnessView{Configured: true, Active: active, Reachable: w.State != "unreachable"})...)
		if w.State == "faulted" {
			why := w.Cause
			if why == "" {
				why = "no cause given"
			}
			out = append(out, Cond{ID: "AL-WIT-1", Class: Problem, Severity: "warning", Req: "R-SW-29",
				Reason: "the lease witness is faulted (" + why + "): the pair is on today's failover while it is away; see `dmzd-witness status` on the witness host"})
		}
	}
	if j.Phase == "fenced" {
		out = append(out, Cond{ID: "AL-WIT-5", Class: Problem, Severity: "critical", Req: "R-SW-29",
			Reason: "this node fenced itself by the lease (" + strings.TrimSpace(j.Reason) + "): it does not carry the WAN until it holds the lease again"})
	}
	if b := j.PeerBye; b != nil { // R-HA-42: the guard keeps the key for 120 s after the knell
		out = append(out, Cond{ID: "AL-HA-18", Class: Problem, Severity: "info", Req: "R-HA-42",
			Reason: "the peer's guard announced its stop (it was " + b.Role + ", why: " + b.Why + "): it is going away on purpose; a heartbeat of its new boot clears this"})
	}
	alarm := ""
	if j.LinkAlarm != nil {
		alarm = *j.LinkAlarm
	}
	return append(out, LinkConds(j.Phase, j.Reason, alarm)...)
}
