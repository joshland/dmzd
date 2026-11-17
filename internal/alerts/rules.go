// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// The rules built so far; every id they raise is a row of docs/ALERT-CATALOGUE.md (a test checks it).

// ServiceDown: a unit dmzd manages is not active.
func ServiceDown(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	for _, s := range cur.Samples {
		if s.Name == "dmz_service_active" && s.Value == 0 {
			u := label(s, "unit")
			out = append(out, Cond{ID: "AL-SVC-1", Subject: u, Class: Problem, Severity: "critical", For: 10 * time.Second, Req: "R-APPLY-24",
				Reason: fmt.Sprintf("the managed service %s is not running", u)})
		}
	}
	return out
}

// WANLink: the WAN interface has no carrier, or is gone (AL-WAN-1).
func WANLink(wan string) Rule {
	return func(cur, _ *metrics.Snapshot) []Cond {
		present, ok := cur.Get("dmz_link_present", "iface", wan)
		carrier, haveCarrier := cur.Get("dmz_link_carrier", "iface", wan)
		switch {
		case ok && present == 0:
			return []Cond{{ID: "AL-WAN-1", Subject: wan, Class: Problem, Severity: "critical", For: 5 * time.Second, Reason: "the WAN interface " + wan + " does not exist"}}
		case haveCarrier && carrier == 0:
			return []Cond{{ID: "AL-WAN-1", Subject: wan, Class: Problem, Severity: "critical", For: 5 * time.Second, Reason: "the WAN link " + wan + " has no carrier"}}
		}
		return nil
	}
}

// ConntrackFull: more than 80 % of the connection tracking table is in use.
func ConntrackFull(cur, _ *metrics.Snapshot) []Cond {
	n, ok1 := cur.Get("dmz_conntrack_entries")
	max, ok2 := cur.Get("dmz_conntrack_max")
	if ok1 && ok2 && max > 0 && n/max > 0.8 {
		return []Cond{{ID: "AL-CT-1", Subject: "conntrack", Class: Problem, Severity: "warning", For: time.Minute,
			Reason: fmt.Sprintf("the connection table is %.0f %% full (%.0f of %.0f); new connections are dropped when it is", 100*n/max, n, max)}}
	}
	return nil
}

// HALeak: the ha_leak counter rose, HA signalling tried to leave on the shared WAN (AL-HA-6, a defect).
func HALeak(cur, prev *metrics.Snapshot) []Cond {
	if prev == nil {
		return nil
	}
	a, ok1 := cur.Get("dmz_nft_counter_packets_total", "name", "ha_leak")
	b, ok2 := prev.Get("dmz_nft_counter_packets_total", "name", "ha_leak")
	if ok1 && ok2 && a > b {
		return []Cond{{ID: "AL-HA-6", Subject: "ha_leak", Class: Defect, Severity: "critical", Req: "R-SW-2",
			Reason: fmt.Sprintf("HA signalling tried to leave on the WAN (%.0f packets dropped)", a-b)}}
	}
	return nil
}

// HAFault: this node's VRRP state is FAULT.
func HAFault(cur, _ *metrics.Snapshot) []Cond {
	if v, ok := cur.Get("dmz_ha_state", "state", "FAULT"); ok && v == 1 {
		return []Cond{{ID: "AL-HA-20", Subject: "vrrp", Class: Problem, Severity: "critical", For: 5 * time.Second, Reason: "this node is in VRRP state FAULT and carries no traffic"}}
	}
	return nil
}

// ApplyExpiring: an apply waits for its confirm and rolls back within a minute.
func ApplyExpiring(cur, _ *metrics.Snapshot) []Cond {
	if v, ok := cur.Get("dmz_apply_pending_seconds_left"); ok && v < 60 {
		return []Cond{{ID: "AL-APPLY-1", Subject: "apply", Class: Problem, Severity: "warning", Reason: fmt.Sprintf("an unconfirmed apply rolls back in %.0f s", max(v, 0)), Req: "R-APPLY-52"}}
	}
	return nil
}

// ApplyStateCorrupt: the state of an earlier apply is unreadable, so applies are refused until an operator clears it (AL-APPLY-2, R-APPLY-55).
func ApplyStateCorrupt(cur, _ *metrics.Snapshot) []Cond {
	if v, ok := cur.Get("dmz_apply_state_corrupt"); ok && v > 0 {
		return []Cond{{ID: "AL-APPLY-2", Subject: "apply", Class: Problem, Severity: "critical", Req: "R-APPLY-55",
			Reason: "the state of an earlier apply is unreadable; applies are refused (see the dmzd journal for the file; remove pending.json and snapshot.json in /var/lib/dmz/apply and restart dmzd)"}}
	}
	return nil
}

// BGPSessionDown: a configured BGP neighbor is not Established (AL-RTG-1). BIRD itself failing to answer is the same problem seen from outside (subject "bird").
func BGPSessionDown(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	if v, ok := cur.Get("dmz_bgp_birdc_ok"); ok && v == 0 {
		out = append(out, Cond{ID: "AL-RTG-1", Subject: "bird", Class: Problem, Severity: "critical", For: 30 * time.Second, Req: "R-RTG-5",
			Reason: "BIRD does not answer, so the BGP sessions are unknown (is bird.service running with the main config that includes dmz-routing.conf?)"})
	}
	for _, s := range cur.Samples {
		if s.Name == "dmz_bgp_session_up" && s.Value == 0 {
			n := label(s, "neighbor")
			out = append(out, Cond{ID: "AL-RTG-1", Subject: n, Class: Problem, Severity: "critical", For: 30 * time.Second, Req: "R-RTG-5",
				Reason: fmt.Sprintf("the BGP session with %s is not Established: routes through it are gone (dmzctl routing status; the neighbor's address, AS and the firewall rule for tcp 179 are the usual causes)", n)})
		}
	}
	return out
}

// ExpiryOverdue: a runtime switch is past its deadline and has not been reverted (AL-EXP-1, R-CLI-38): the daemon's expiry loop is not working.
func ExpiryOverdue(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	for _, s := range cur.Samples {
		if s.Name == "dmz_expiry_seconds_left" && s.Value < -120 {
			n := label(s, "switch") + " " + label(s, "name")
			out = append(out, Cond{ID: "AL-EXP-1", Subject: n, Class: Problem, Severity: "warning", Req: "R-CLI-38",
				Reason: fmt.Sprintf("the switch %s was due %.0f s ago and is still on: the daemon's expiry loop did not revert it (dmzctl expire run does it by hand)", n, -s.Value)})
		}
	}
	return out
}

// Standard is the rule set for a box whose WAN interface is wan.
func Standard(wan string) []Rule {
	return []Rule{ServiceDown, WANLink(wan), ConntrackFull, HALeak, HAFault, ApplyExpiring, ApplyStateCorrupt, BGPSessionDown, ExpiryOverdue}
}

func label(s metrics.Sample, k string) string {
	for _, l := range s.Labels {
		if l.K == k {
			return l.V
		}
	}
	return ""
}
