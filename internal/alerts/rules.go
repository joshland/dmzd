// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// The rules built so far; the ids are those of PLATFORM-ALERTING section 5 where one exists (AL-WAN-1, AL-HA-6) and new ones otherwise (AL-SVC-1, AL-CT-1,
// AL-HA-20, AL-APPLY-1), to be added to that catalogue.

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

// Standard is the rule set for a box whose WAN interface is wan.
func Standard(wan string) []Rule {
	return []Rule{ServiceDown, WANLink(wan), ConntrackFull, HALeak, HAFault, ApplyExpiring, ApplyStateCorrupt}
}

func label(s metrics.Sample, k string) string {
	for _, l := range s.Labels {
		if l.K == k {
			return l.V
		}
	}
	return ""
}
