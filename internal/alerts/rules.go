// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// The rules built so far; every id they raise is a row of docs/admin/ALERT-CATALOGUE.md (a test checks it).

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

// WANLink: the WAN interface has no carrier, or is gone (AL-WAN-1). Not on a node of a shared-WAN pair while the peer holds the WAN: the standby has
// no wan0 by design (R-ALERT-12).
func WANLink(wan string) Rule {
	return func(cur, _ *metrics.Snapshot) []Cond {
		if peer, ok := cur.Get("dmz_ha_wan_holder", "holder", "peer"); ok && peer == 1 {
			return nil
		}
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

// NATLeak is AL-NAT-1 (R-NAT-8, report-84): the nat_leak counter rose, so packets with a LAN source were still un-NATed after the NAT chain on their way
// out of the WAN and the guard dropped them: a conntrack entry without NAT exists. A defect, critical, raised at once; it stays until acknowledged, as
// AL-HA-6 does, because the daemon deletes the entry within seconds (R-NAT-9) and the event must still be seen.
func NATLeak(cur, prev *metrics.Snapshot) []Cond {
	if prev == nil {
		return nil
	}
	a, ok1 := cur.Get("dmz_nft_counter_packets_total", "name", "nat_leak")
	b, ok2 := prev.Get("dmz_nft_counter_packets_total", "name", "nat_leak")
	if ok1 && ok2 && a > b {
		// R-NAT-8 (report-96): conntrackd commits entries without NAT at every takeover and nat-heal removes them; a rise inside the role-change window
		// of the limiter is that known effect, so it is a warning that clears by itself, not a critical defect that waits for an acknowledgement.
		if rc, ok := cur.Get("dmz_ha_rolerate_changes"); ok && rc > 0 {
			return []Cond{{ID: "AL-NAT-1", Subject: "nat_leak", Class: Problem, Severity: "warning", Req: "R-NAT-8",
				Reason: fmt.Sprintf("%.0f packets with a LAN source were dropped after NAT during a role change (conntrackd committed entries without NAT; "+
					"dmzd deletes them, R-NAT-9). Expected at a takeover; a rise outside a role change is a critical defect", a-b)}}
		}
		return []Cond{{ID: "AL-NAT-1", Subject: "nat_leak", Class: Defect, Severity: "critical", Req: "R-NAT-8",
			Reason: fmt.Sprintf("%.0f packets with a LAN source were about to leave the WAN without NAT and were dropped: a conntrack entry without NAT "+
				"(report-84). dmzd deletes such entries itself (R-NAT-9; journalctl -t dmz-nat names the flows); if the count keeps rising run "+
				"dmzctl conn nat-heal, or delete by hand with conntrack -D -s <host> -q <host>, and report it", a-b)}}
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

// HAFault: this node's VRRP state is FAULT. A held node (R-HA-59) is in FAULT on purpose: it raises AL-HA-35, information, in its place.
func HAFault(cur, _ *metrics.Snapshot) []Cond {
	if v, ok := cur.Get("dmz_ha_held"); ok && v == 1 {
		return []Cond{{ID: "AL-HA-35", Subject: "hold", Class: Problem, Severity: "info", Req: "R-HA-59",
			Reason: "`dmzctl ha hold on` keeps every shared address of this node offline, also across reboots; `dmzctl ha hold off` releases it"}}
	}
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

// TunnelDown: a site-to-site tunnel, IPsec or WireGuard, has had no live session for the hold time (AL-VPN-1, R-IPSEC-18). A WireGuard road warrior is not a site and never
// raises it (the metric carries site="true" for a site only); an IPsec tunnel is always one. The subject is the tunnel, with the peer for WireGuard.
func TunnelDown(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	for _, s := range cur.Samples {
		if s.Name != "dmz_vpn_tunnel_up" || s.Value != 0 || label(s, "site") != "true" {
			continue
		}
		t, kind, peer := label(s, "tunnel"), label(s, "kind"), label(s, "peer")
		subject, how := t, "IPsec: charon holds no IKE SA and child SA for it (dmzctl vpn status; the peer's address and identity, the secret and the proposals are the usual causes)"
		if kind == "wireguard" {
			subject, how = t+"/"+peer, "WireGuard: no handshake within 3 minutes (dmzctl vpn status; the peer's endpoint, its key and the firewall in front of it)"
		}
		out = append(out, Cond{ID: "AL-VPN-1", Subject: subject, Class: Problem, Severity: "critical", For: 120 * time.Second, Req: "R-IPSEC-18",
			Reason: fmt.Sprintf("the site tunnel %s to %s is down; %s", t, peer, how)})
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

// HAGuard: the HA guard stopped (AL-HA-21), a heartbeat path is down (AL-HA-22), a takeback failed (AL-HA-23), and the alarms the guard itself raises are passed on (AL-HA-25, -30, -31:
// the doctor reads them from the guard's status file, this makes them an alert Prometheus and Alertmanager see). Owner, 2026-10-30: the HA guard is super important.
func HAGuard(cur, prev *metrics.Snapshot) []Cond {
	var out []Cond
	if v, ok := cur.Get("dmz_ha_guard_up"); ok && v == 0 {
		out = append(out, Cond{ID: "AL-HA-21", Subject: "guard", Class: Problem, Severity: "critical", For: 30 * time.Second, Req: "R-SW-7",
			Reason: "the HA guard has stopped writing its status: this node's failover decisions are not being made (systemctl status dmz-ha-guard)"})
	}
	for _, s := range cur.Samples {
		switch s.Name {
		case "dmz_ha_guard_path_up":
			if s.Value == 0 {
				p := label(s, "interface")
				out = append(out, Cond{ID: "AL-HA-22", Subject: p, Class: Problem, Severity: "warning", For: 60 * time.Second, Req: "R-HA-25",
					Reason: "the peer is not seen on the heartbeat path " + p + " (the other paths and the HA link still decide)"})
			}
		case "dmz_ha_guard_alarm":
			id, subj := label(s, "id"), label(s, "subject")
			sev := map[string]string{"AL-HA-25": "warning", "AL-HA-30": "critical", "AL-HA-31": "critical"}[id]
			if sev == "" || (id == "AL-HA-30" && label(s, "operator") == "1") { // Q-HA-41: only the operator's own role changes tripped it
				sev = "warning"
			}
			out = append(out, Cond{ID: id, Subject: subj, Class: Problem, Severity: sev, Reason: "the HA guard raised " + id + " for " + subj + " (dmzctl ha status, dmzctl doctor)"})
		}
	}
	if prev != nil {
		a, ok1 := cur.Get("dmz_ha_guard_takeback_failed")
		b, ok2 := prev.Get("dmz_ha_guard_takeback_failed")
		if ok1 && ok2 && a > b {
			out = append(out, Cond{ID: "AL-HA-23", Subject: "takeback", Class: Problem, Severity: "warning", Req: "R-ALERT-8",
				Reason: fmt.Sprintf("a takeback of the shared WAN failed (%.0f in all); the guard backs off and retries", a)})
		}
	}
	return out
}

// ClockUnsynchronised: chronyd does not answer or the clock is not synchronised to a real source for five minutes (AL-TIME-2), or its offset is half a second or more (AL-TIME-3).
func ClockUnsynchronised(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	if v, ok := cur.Get("dmz_chrony_up"); ok && v == 0 {
		out = append(out, Cond{ID: "AL-TIME-2", Subject: "chronyd", Class: Problem, Severity: "warning", For: 5 * time.Minute, Req: "R-TIME-13", Reason: "chronyd does not answer (is chronyd.service running?)"})
	} else if v, ok := cur.Get("dmz_chrony_synchronised"); ok && v == 0 {
		out = append(out, Cond{ID: "AL-TIME-2", Subject: "chronyd", Class: Problem, Severity: "warning", For: 5 * time.Minute, Req: "R-TIME-13",
			Reason: "the clock is not synchronised to a real source (dmzctl doctor shows the sources; AL-TIME-1 is the defect form)"})
	}
	if off, ok := cur.Get("dmz_chrony_offset_seconds"); ok && off >= 0.5 {
		out = append(out, Cond{ID: "AL-TIME-3", Subject: "chronyd", Class: Problem, Severity: "warning", For: 5 * time.Minute, Req: "R-TIME-13",
			Reason: fmt.Sprintf("the clock is %.2f s off NTP time", off)})
	}
	return out
}

// APICert: on a node with the pair CA, the API certificate is not the CA's or expires within 14 days (AL-API-1, R-API-20): the daemon renews it 30
// days before, so this means the renewal has failed; or the pair CA itself expires within a year (subject `pair CA`).
func APICert(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	if v, ok := cur.Get("dmz_api_cert_pair_ca"); ok && v == 0 {
		out = append(out, Cond{ID: "AL-API-1", Subject: "api certificate", Class: Problem, Severity: "warning", Req: "R-API-20",
			Reason: "this node has the pair CA but its API certificate is not issued by it: Prometheus and the peer refuse it (dmzctl ha ca status; the journal of dmzd says why it was not issued)"})
	}
	if v, ok := cur.Get("dmz_api_cert_seconds_left"); ok && v < pairca.WarnBefore.Seconds() {
		out = append(out, Cond{ID: "AL-API-1", Subject: "api certificate", Class: Problem, Severity: "warning", Req: "R-API-20",
			Reason: fmt.Sprintf("this node's API certificate expires in %.0f days and was not renewed (dmzd renews it 30 days before): dmzctl ha ca status; the journal of dmzd says why", v/86400)})
	}
	if v, ok := cur.Get("dmz_pair_ca_seconds_left"); ok && v < 365*86400 {
		out = append(out, Cond{ID: "AL-API-1", Subject: "pair CA", Class: Problem, Severity: "warning", Req: "R-API-18",
			Reason: fmt.Sprintf("the pair CA expires in %.0f days: node certificates are never issued beyond it (docs/admin/FIELD-OPERATIONS.md, the pair CA)", v/86400)})
	}
	return out
}

// OSPFNeighbors: OSPF is configured on interfaces and no neighbor is Full (AL-RTG-3), or a neighbor is stuck short of Full (AL-RTG-4).
func OSPFNeighbors(cur, _ *metrics.Snapshot) []Cond {
	var out []Cond
	if n, ok := cur.Get("dmz_ospf_interfaces"); ok && n > 0 {
		if v, ok := cur.Get("dmz_ospf_birdc_ok"); ok && v == 0 {
			out = append(out, Cond{ID: "AL-RTG-3", Subject: "bird", Class: Problem, Severity: "warning", For: 60 * time.Second, Req: "R-RTG-1", Reason: "BIRD does not answer, so the OSPF neighbors are unknown"})
		} else if full, ok := cur.Get("dmz_ospf_neighbors_full"); ok && full == 0 {
			out = append(out, Cond{ID: "AL-RTG-3", Subject: "ospf", Class: Problem, Severity: "warning", For: 60 * time.Second, Req: "R-RTG-1",
				Reason: "OSPF runs on " + fmt.Sprintf("%.0f", n) + " interface(s) and no neighbor is in state Full: no routes are learned (dmzctl routing status)"})
		}
	}
	for _, s := range cur.Samples {
		if s.Name == "dmz_ospf_neighbor_full" && s.Value == 0 {
			nb := label(s, "router_id") + " on " + label(s, "interface")
			out = append(out, Cond{ID: "AL-RTG-4", Subject: nb, Class: Problem, Severity: "warning", For: 60 * time.Second, Req: "R-RTG-1",
				Reason: "the OSPF neighbor " + nb + " is not Full (stuck in Init, 2-Way or ExStart: check MTU, area and timers)"})
		}
	}
	return out
}

// Standard is the rule set for a box whose WAN interface is wan.
func Standard(wan string) []Rule {
	return []Rule{ServiceDown, WANLink(wan), ConntrackFull, HALeak, NATLeak, HAFault, ApplyExpiring, ApplyStateCorrupt, BGPSessionDown, TunnelDown, ExpiryOverdue, HAGuard, ClockUnsynchronised, OSPFNeighbors, APICert}
}

func label(s metrics.Sample, k string) string {
	for _, l := range s.Labels {
		if l.K == k {
			return l.V
		}
	}
	return ""
}
