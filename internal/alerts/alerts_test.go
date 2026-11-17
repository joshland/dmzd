// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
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
