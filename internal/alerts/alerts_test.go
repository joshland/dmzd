// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

func snap(t0 time.Time, sec int, samples ...metrics.Sample) *metrics.Snapshot {
	return &metrics.Snapshot{Time: t0.Add(time.Duration(sec) * time.Second), Samples: samples}
}

func svc(unit string, v float64) metrics.Sample {
	return metrics.Sample{Name: "dmz_service_active", Labels: []metrics.Label{{K: "unit", V: unit}}, Value: v}
}

func state(e *Engine, id string) string {
	for _, a := range e.List(true) {
		if a.ID == id {
			return a.State
		}
	}
	return "none"
}

func TestProblemDebounceFiresAndResolves(t *testing.T) {
	t0 := time.Unix(1000, 0)
	e := &Engine{Rules: []Rule{ServiceDown}, Node: "a"}
	e.Eval(snap(t0, 0, svc("dnsdist", 0)))
	if state(e, "AL-SVC-1") != "none" {
		t.Error("a problem must wait for its `for` time")
	}
	e.Eval(snap(t0, 5, svc("dnsdist", 0)))
	if state(e, "AL-SVC-1") != "none" {
		t.Error("5 s is not 10 s")
	}
	e.Eval(snap(t0, 11, svc("dnsdist", 0)))
	if state(e, "AL-SVC-1") != "firing" {
		t.Fatalf("after 10 s: %v", e.List(true))
	}
	a := e.List(false)[0]
	if a.Subject != "dnsdist" || a.Severity != "critical" || a.Count != 1 || a.Node != "a" {
		t.Errorf("alert: %+v", a)
	}
	e.Eval(snap(t0, 12, svc("dnsdist", 1)))
	if state(e, "AL-SVC-1") != "firing" {
		t.Error("it resolves only after being clear for the same time")
	}
	e.Eval(snap(t0, 30, svc("dnsdist", 1)))
	if state(e, "AL-SVC-1") != "resolved" {
		t.Errorf("after being clear: %v", e.List(true))
	}
	if len(e.List(false)) != 0 {
		t.Error("a resolved alert is not in the default list")
	}
}

func TestAShortBlipNeverFires(t *testing.T) {
	t0 := time.Unix(1000, 0)
	e := &Engine{Rules: []Rule{ServiceDown}}
	e.Eval(snap(t0, 0, svc("x", 0)))
	e.Eval(snap(t0, 3, svc("x", 1)))
	e.Eval(snap(t0, 20, svc("x", 1)))
	if state(e, "AL-SVC-1") != "none" {
		t.Errorf("a blip shorter than `for` raised %v", e.List(true))
	}
}

func leak(n float64) metrics.Sample {
	return metrics.Sample{Name: "dmz_nft_counter_packets_total", Labels: []metrics.Label{{K: "name", V: "ha_leak"}}, Value: n}
}

func TestDefectFiresAtOnceAndStaysUntilAcknowledged(t *testing.T) {
	t0 := time.Unix(1000, 0)
	e := &Engine{Rules: []Rule{HALeak}}
	e.Eval(snap(t0, 0, leak(0)))
	e.Eval(snap(t0, 10, leak(2)))
	if state(e, "AL-HA-6") != "firing" {
		t.Fatalf("a defect fires at once: %v", e.List(true))
	}
	e.Eval(snap(t0, 600, leak(2)))
	if state(e, "AL-HA-6") != "firing" {
		t.Error("a defect does not resolve by itself")
	}
	if err := e.Ack("AL-HA-6", "ha_leak"); err != nil {
		t.Fatal(err)
	}
	e.Eval(snap(t0, 610, leak(2)))
	if state(e, "AL-HA-6") != "resolved" {
		t.Errorf("an acknowledged defect with no new leak resolves: %v", e.List(true))
	}
	if err := e.Ack("AL-HA-6", "ha_leak"); err == nil {
		t.Error("acknowledging a resolved alert is an error")
	}
}

func TestSamplesAndSorting(t *testing.T) {
	t0 := time.Unix(1000, 0)
	e := &Engine{Rules: []Rule{ConntrackFull, HAFault, ApplyExpiring}}
	mk := func(n string, kv string, v float64) metrics.Sample {
		s := metrics.Sample{Name: n, Value: v}
		if kv != "" {
			s.Labels = []metrics.Label{{K: "state", V: kv}}
		}
		return s
	}
	cur := func(sec int) *metrics.Snapshot {
		return snap(t0, sec, mk("dmz_conntrack_entries", "", 900), mk("dmz_conntrack_max", "", 1000), mk("dmz_ha_state", "FAULT", 1), mk("dmz_apply_pending_seconds_left", "", 30))
	}
	e.Eval(cur(0))
	e.Eval(cur(70))
	l := e.List(false)
	if len(l) != 3 || l[0].Severity != "critical" || l[1].Severity != "warning" {
		t.Fatalf("critical first: %+v", l)
	}
	var firing int
	for _, s := range e.Samples() {
		if s.Name == "dmz_alert_firing" && s.Value == 1 {
			firing++
		}
	}
	if firing != 3 {
		t.Errorf("dmz_alert_firing samples: %v", e.Samples())
	}
}

// R-ALERT-12: the standby of a shared-WAN pair has no wan0; the peer holds the WAN, so AL-WAN-1 stays quiet there.
func TestWANLinkRule_RALERT12_StandbyOfASharedWANIsQuiet(t *testing.T) {
	r := WANLink("wan0")
	wan := func(name string, v float64) metrics.Sample {
		return metrics.Sample{Name: name, Labels: []metrics.Label{{K: "iface", V: "wan0"}}, Value: v}
	}
	holder := func(who string) metrics.Sample {
		return metrics.Sample{Name: "dmz_ha_wan_holder", Labels: []metrics.Label{{K: "holder", V: who}}, Value: 1}
	}
	cases := []struct {
		name string
		s    []metrics.Sample
		want int
	}{
		{"standby, wan0 absent, peer holds", []metrics.Sample{wan("dmz_link_present", 0), holder("peer")}, 0},
		{"holder, wan0 absent", []metrics.Sample{wan("dmz_link_present", 0), holder("self")}, 1},
		{"holder, no carrier", []metrics.Sample{wan("dmz_link_present", 1), wan("dmz_link_carrier", 0), holder("self")}, 1},
		{"not an HA node, wan0 absent", []metrics.Sample{wan("dmz_link_present", 0)}, 1},
	}
	for _, c := range cases {
		if got := r(snap(time.Unix(0, 0), 0, c.s...), nil); len(got) != c.want {
			t.Errorf("%s: %d conditions, want %d: %v", c.name, len(got), c.want, got)
		}
	}
}

func TestWANLinkRule(t *testing.T) {
	r := WANLink("wan0")
	down := snap(time.Unix(0, 0), 0, metrics.Sample{Name: "dmz_link_present", Labels: []metrics.Label{{K: "iface", V: "wan0"}}, Value: 1},
		metrics.Sample{Name: "dmz_link_carrier", Labels: []metrics.Label{{K: "iface", V: "wan0"}}, Value: 0})
	if c := r(down, nil); len(c) != 1 || c[0].ID != "AL-WAN-1" {
		t.Errorf("no carrier: %v", c)
	}
	up := snap(time.Unix(0, 0), 0, metrics.Sample{Name: "dmz_link_carrier", Labels: []metrics.Label{{K: "iface", V: "wan0"}}, Value: 1})
	if c := r(up, nil); len(c) != 0 {
		t.Errorf("carrier: %v", c)
	}
}

// R-RTG-5, AL-RTG-1: a BGP neighbor that is not Established is a critical problem with a hold time; BIRD not answering is one with the subject bird; an Established one is quiet.
func TestBGPSessionDown_ALRTG1(t *testing.T) {
	sn := &metrics.Snapshot{Samples: []metrics.Sample{
		{Name: "dmz_bgp_session_up", Labels: []metrics.Label{{K: "neighbor", V: "core"}}, Value: 1},
		{Name: "dmz_bgp_session_up", Labels: []metrics.Label{{K: "neighbor", V: "edge-1"}}, Value: 0},
	}}
	got := BGPSessionDown(sn, nil)
	if len(got) != 1 || got[0].ID != "AL-RTG-1" || got[0].Subject != "edge-1" || got[0].Severity != "critical" || got[0].For != 30*time.Second || got[0].Class != Problem {
		t.Errorf("one critical problem for edge-1 with a 30 s hold, got %+v", got)
	}
	down := &metrics.Snapshot{Samples: []metrics.Sample{{Name: "dmz_bgp_birdc_ok", Value: 0}}}
	if got := BGPSessionDown(down, nil); len(got) != 1 || got[0].Subject != "bird" {
		t.Errorf("BIRD not answering: %+v", got)
	}
	if got := BGPSessionDown(&metrics.Snapshot{}, nil); len(got) != 0 {
		t.Errorf("a box without BGP raises nothing: %+v", got)
	}
}

// R-CLI-38, AL-EXP-1: a switch more than two minutes past its deadline raises a warning; one still pending, or just due, does not.
func TestExpiryOverdue_ALEXP1(t *testing.T) {
	mk := func(left float64) *metrics.Snapshot {
		return &metrics.Snapshot{Samples: []metrics.Sample{{Name: "dmz_expiry_seconds_left", Labels: []metrics.Label{{K: "switch", V: "monitor"}, {K: "name", V: "monitor"}}, Value: left}}}
	}
	if got := ExpiryOverdue(mk(-300), nil); len(got) != 1 || got[0].ID != "AL-EXP-1" || got[0].Severity != "warning" || got[0].Subject != "monitor monitor" {
		t.Errorf("overdue: %+v", got)
	}
	for _, left := range []float64{600, 0, -60} {
		if got := ExpiryOverdue(mk(left), nil); len(got) != 0 {
			t.Errorf("%v s left raises nothing: %+v", left, got)
		}
	}
}

func msnap(ss ...metrics.Sample) *metrics.Snapshot { return &metrics.Snapshot{Samples: ss} }
func smp(name string, v float64, kv ...string) metrics.Sample {
	s := metrics.Sample{Name: name, Value: v}
	for i := 0; i+1 < len(kv); i += 2 {
		s.Labels = append(s.Labels, metrics.Label{K: kv[i], V: kv[i+1]})
	}
	return s
}

// The HA guard (owner: super important): a stopped guard, a silent heartbeat path, a failed takeback and the guard's own alarms are alerts.
func TestHAGuard_ALHA21_22_23(t *testing.T) {
	cur := msnap(smp("dmz_ha_guard_up", 0), smp("dmz_ha_guard_path_up", 1, "interface", "ens20"), smp("dmz_ha_guard_path_up", 0, "interface", "ens21"),
		smp("dmz_ha_guard_takeback_failed", 3), smp("dmz_ha_guard_alarm", 1, "id", "AL-HA-30", "subject", "rolerate"), smp("dmz_ha_guard_alarm", 1, "id", "AL-HA-25", "subject", "ll:ens21"))
	prev := msnap(smp("dmz_ha_guard_takeback_failed", 2))
	got := map[string]Cond{}
	for _, c := range HAGuard(cur, prev) {
		got[c.ID+" "+c.Subject] = c
	}
	for _, want := range []struct{ key, sev string }{{"AL-HA-21 guard", "critical"}, {"AL-HA-22 ens21", "warning"}, {"AL-HA-23 takeback", "warning"}, {"AL-HA-30 rolerate", "critical"}, {"AL-HA-25 ll:ens21", "warning"}} {
		if c, ok := got[want.key]; !ok || c.Severity != want.sev || c.Class != Problem {
			t.Errorf("%s: %+v", want.key, c)
		}
	}
	if len(got) != 5 {
		t.Errorf("exactly five conditions (the up path raises none): %v", got)
	}
	if got := HAGuard(msnap(smp("dmz_ha_guard_up", 1), smp("dmz_ha_guard_takeback_failed", 2)), msnap(smp("dmz_ha_guard_takeback_failed", 2))); len(got) != 0 {
		t.Errorf("a healthy guard raises nothing: %+v", got)
	}
}

// AL-TIME-2 and -3: chronyd silent or unsynchronised, and an offset of half a second or more, each with a five minute hold.
func TestClockUnsynchronised_ALTIME2_3(t *testing.T) {
	got := ClockUnsynchronised(msnap(smp("dmz_chrony_up", 1), smp("dmz_chrony_synchronised", 0), smp("dmz_chrony_offset_seconds", 0.9)), nil)
	if len(got) != 2 || got[0].ID != "AL-TIME-2" || got[1].ID != "AL-TIME-3" || got[0].For != 5*time.Minute {
		t.Errorf("%+v", got)
	}
	if got := ClockUnsynchronised(msnap(smp("dmz_chrony_up", 0)), nil); len(got) != 1 || got[0].ID != "AL-TIME-2" {
		t.Errorf("chronyd down: %+v", got)
	}
	if got := ClockUnsynchronised(msnap(smp("dmz_chrony_up", 1), smp("dmz_chrony_synchronised", 1), smp("dmz_chrony_offset_seconds", 0.01)), nil); len(got) != 0 {
		t.Errorf("a good clock raises nothing: %+v", got)
	}
	if got := ClockUnsynchronised(msnap(), nil); len(got) != 0 {
		t.Errorf("no time section, nothing: %+v", got)
	}
}

// AL-RTG-3 and -4: OSPF configured and nobody Full (or BIRD silent), and a neighbor stuck short of Full.
func TestOSPFNeighbors_ALRTG3_4(t *testing.T) {
	got := OSPFNeighbors(msnap(smp("dmz_ospf_interfaces", 2), smp("dmz_ospf_birdc_ok", 1), smp("dmz_ospf_neighbors_full", 0), smp("dmz_ospf_neighbor_full", 0, "router_id", "10.0.0.3", "interface", "ens20")), nil)
	if len(got) != 2 || got[0].ID != "AL-RTG-3" || got[0].Subject != "ospf" || got[1].ID != "AL-RTG-4" || got[1].Subject != "10.0.0.3 on ens20" {
		t.Errorf("%+v", got)
	}
	if got := OSPFNeighbors(msnap(smp("dmz_ospf_interfaces", 1), smp("dmz_ospf_birdc_ok", 0)), nil); len(got) != 1 || got[0].Subject != "bird" {
		t.Errorf("BIRD silent: %+v", got)
	}
	if got := OSPFNeighbors(msnap(smp("dmz_ospf_interfaces", 1), smp("dmz_ospf_birdc_ok", 1), smp("dmz_ospf_neighbors_full", 1), smp("dmz_ospf_neighbor_full", 1, "router_id", "10.0.0.2", "interface", "ens19")), nil); len(got) != 0 {
		t.Errorf("a Full neighbor raises nothing: %+v", got)
	}
	if got := OSPFNeighbors(msnap(), nil); len(got) != 0 {
		t.Errorf("no OSPF, nothing: %+v", got)
	}
}

// R-ALERT-13: AL-WAN-3 for a silent gateway, held 60 s.
func TestWANGatewayConds_RALERT13(t *testing.T) {
	if c := WANGatewayConds(WANGateway{Wan: "wan0", Gateway: "198.51.100.1", Up: true}); len(c) != 0 {
		t.Errorf("answering: %v", c)
	}
	c := WANGatewayConds(WANGateway{Wan: "wan0", Gateway: "198.51.100.1"})
	if len(c) != 1 || c[0].ID != "AL-WAN-3" || c[0].For != time.Minute || c[0].Severity != "critical" {
		t.Errorf("silent: %+v", c)
	}
}

// R-ALERT-14: AL-WAN-4 only when every target is silent, held for down_after; it names the targets.
func TestUplinkConds_RALERT14(t *testing.T) {
	up := UplinkTarget{Kind: "gateway", Addr: "198.51.100.1", Up: true}
	down := UplinkTarget{Kind: "public", Addr: "1.1.1.1"}
	if c := UplinkConds("wan0", time.Minute, nil); len(c) != 0 {
		t.Errorf("no targets: %v", c)
	}
	if c := UplinkConds("wan0", time.Minute, []UplinkTarget{up, down}); len(c) != 0 {
		t.Errorf("one answers: %v", c)
	}
	c := UplinkConds("wan0", 90*time.Second, []UplinkTarget{{Kind: "gateway", Addr: "198.51.100.1"}, down})
	if len(c) != 1 || c[0].ID != "AL-WAN-4" || c[0].For != 90*time.Second || c[0].Severity != "critical" || !strings.Contains(c[0].Reason, "public 1.1.1.1") || !strings.Contains(c[0].Reason, "gateway 198.51.100.1") {
		t.Errorf("all silent: %+v", c)
	}
}

// Q-HA-41: AL-HA-30 raised only by role changes that followed an operator's action (the `operator` label of dmz_ha_guard_alarm) is a warning; without it, critical.
func TestHAGuard_ALHA30_OperatorIsAWarning(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    metrics.Sample
		sev  string
	}{
		{"automatic", smp("dmz_ha_guard_alarm", 1, "id", "AL-HA-30", "subject", "role changes"), "critical"},
		{"operator", smp("dmz_ha_guard_alarm", 1, "id", "AL-HA-30", "subject", "role changes", "operator", "1"), "warning"},
	} {
		got := HAGuard(msnap(smp("dmz_ha_guard_up", 1), tc.s), msnap(smp("dmz_ha_guard_up", 1)))
		if len(got) != 1 || got[0].ID != "AL-HA-30" || got[0].Severity != tc.sev {
			t.Errorf("%s: %+v", tc.name, got)
		}
	}
}

// R-IPSEC-18, AL-VPN-1: a down IPsec tunnel or WireGuard site raises a critical problem with a 120 s hold; a road warrior (no site label) and an up tunnel are quiet.
func TestTunnelDown_ALVPN1(t *testing.T) {
	l := func(kv ...string) []metrics.Label {
		var o []metrics.Label
		for i := 0; i < len(kv); i += 2 {
			o = append(o, metrics.Label{K: kv[i], V: kv[i+1]})
		}
		return o
	}
	sn := &metrics.Snapshot{Samples: []metrics.Sample{
		{Name: "dmz_vpn_tunnel_up", Labels: l("tunnel", "hq", "kind", "ipsec", "site", "true"), Value: 0},
		{Name: "dmz_vpn_tunnel_up", Labels: l("tunnel", "wg0", "kind", "wireguard", "peer", "branch", "site", "true"), Value: 0},
		{Name: "dmz_vpn_tunnel_up", Labels: l("tunnel", "wg0", "kind", "wireguard", "peer", "laptop"), Value: 0},
		{Name: "dmz_vpn_tunnel_up", Labels: l("tunnel", "up", "kind", "ipsec", "site", "true"), Value: 1},
	}}
	got := TunnelDown(sn, nil)
	if len(got) != 2 {
		t.Fatalf("want two conditions, got %+v", got)
	}
	if got[0].Subject != "hq" || got[1].Subject != "wg0/branch" {
		t.Errorf("subjects: %+v", got)
	}
	for _, c := range got {
		if c.ID != "AL-VPN-1" || c.Severity != "critical" || c.For != 120*time.Second || c.Class != Problem {
			t.Errorf("shape: %+v", c)
		}
	}
}
