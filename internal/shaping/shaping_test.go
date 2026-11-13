// SPDX-License-Identifier: GPL-2.0-only

package shaping

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-NET-12. TestDecode_RNET12_DefaultsAndArgs: the defaults are ethernet, nat on, ack-filter off; the ACK filter is on the egress line only.
func TestDecode_RNET12_DefaultsAndArgs(t *testing.T) {
	for _, tc := range []struct{ yml, egress, ingress string }{
		{"{down: 450mbit, up: 40mbit}",
			"bandwidth 40mbit ethernet nat dual-srchost", "bandwidth 450mbit ethernet nat dual-dsthost ingress"},
		{"{down: 450mbit, up: 40mbit, ack_filter: true}",
			"bandwidth 40mbit ethernet nat dual-srchost ack-filter", "bandwidth 450mbit ethernet nat dual-dsthost ingress"},
		{"{down: 450mbit, up: 40mbit, overhead: docsis, nat: false}",
			"bandwidth 40mbit docsis nonat dual-srchost", "bandwidth 450mbit docsis nonat dual-dsthost ingress"},
		{"{down: 1gbit, up: 1gbit, overhead: 38}",
			"bandwidth 1gbit overhead 38 nat dual-srchost", "bandwidth 1gbit overhead 38 nat dual-dsthost ingress"},
	} {
		v, err := config.Parse([]byte(tc.yml))
		if err != nil {
			t.Fatal(err)
		}
		c, errs := Decode(v)
		if len(errs) > 0 {
			t.Fatalf("%s: %v", tc.yml, errs)
		}
		if c.EgressArgs() != tc.egress || c.IngressArgs() != tc.ingress {
			t.Errorf("%s:\n egress  %q\n ingress %q", tc.yml, c.EgressArgs(), c.IngressArgs())
		}
	}
}

// R-VAL-440. TestValidRate_RVAL440: a rate has a unit.
func TestValidRate_RVAL440(t *testing.T) {
	for s, want := range map[string]bool{"450mbit": true, "1gbit": true, "38.5mbit": true, "900kbit": true, "10bit": true, "0.5mbit": true,
		"450": false, "": false, "mbit": false, "0mbit": false, "01mbit": false, "450 mbit": false, "450Mbit": false, "450mbps": false, "-4mbit": false, "4.mbit": false} {
		if ValidRate(s) != want {
			t.Errorf("ValidRate(%q) = %v, want %v", s, !want, want)
		}
	}
	if !NameOK("wan0") || NameOK("wanlongname1") {
		t.Error("NameOK: wan0 fits, wanlongname1 does not")
	}
}

// R-CLI-50. TestObserve_RCLI50_PeakIsADailyMaximum: the peak is the highest average between two reads, per direction, kept per day for the window.
func TestObserve_RCLI50_PeakIsADailyMaximum(t *testing.T) {
	t0 := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	s := Observe(Seen{}, "wan0", 1000, 1000, t0) // the first read gives no rate
	if _, _, ok := s.Peak(); ok {
		t.Fatal("a first read gave a peak")
	}
	// 60 s later: 75 MB down, 7.5 MB up = 10 Mbit/s down, 1 Mbit/s up
	s = Observe(s, "wan0", 1000+75_000_000, 1000+7_500_000, t0.Add(time.Minute))
	d, u, ok := s.Peak()
	if !ok || d != 10_000_000 || u != 1_000_000 {
		t.Fatalf("peak = %d, %d, %v", d, u, ok)
	}
	// a slower minute does not lower it; a faster one raises the down direction only
	s = Observe(s, "wan0", 1000+75_000_000+1_000, 1000+7_500_000+150_000_000, t0.Add(2*time.Minute))
	d, u, _ = s.Peak()
	if d != 10_000_000 || u != 20_000_000 {
		t.Errorf("peak = %d, %d, want 10000000, 20000000", d, u)
	}
	// a counter that went down (reboot) starts over without a sample and keeps the peak
	s = Observe(s, "wan0", 5, 5, t0.Add(3*time.Minute))
	if d2, u2, _ := s.Peak(); d2 != d || u2 != u {
		t.Errorf("a counter reset changed the peak: %d, %d", d2, u2)
	}
	// a read 3 s after the last is too close to give a rate
	before := s
	s = Observe(s, "wan0", 5+1_000_000_000, 5, t0.Add(3*time.Minute+3*time.Second))
	if s.LastTS != before.LastTS {
		t.Error("a too-close read moved the last timestamp")
	}
	// a different interface starts over
	s = Observe(s, "ens3", 1, 1, t0.Add(4*time.Minute))
	if s.Iface != "ens3" || s.LastRx != 1 {
		t.Errorf("state %+v", s)
	}
	// the window: a day older than Window days is dropped
	s = Observe(s, "ens3", 1, 1, t0.AddDate(0, 0, Window+2))
	if d3, u3, _ := s.Peak(); d3 != 0 || u3 != 0 || s.Days["2026-11-13"] != (Day{}) {
		t.Errorf("an old day is still in the window: %v", s.Days)
	}
}

// R-CLI-50. TestSeen_RCLI50_RoundTrip and TestHumanRate_RCLI50: the state file survives a write and a read; rates print as configured.
func TestSeen_RCLI50_RoundTrip(t *testing.T) {
	t0 := time.Date(2026, 11, 13, 12, 0, 0, 0, time.UTC)
	s := Observe(Observe(Seen{}, "wan0", 0, 0, t0), "wan0", 750_000, 75_000, t0.Add(time.Minute))
	back := Parse(s.JSON())
	d, u, ok := back.Peak()
	if !ok || d != 100_000 || u != 10_000 {
		t.Errorf("peak %d %d %v", d, u, ok)
	}
	if got := Parse([]byte("not json")); got.Iface != "" || len(got.Days) != 0 {
		t.Errorf("garbage gave %+v", got)
	}
	for bps, want := range map[int64]string{450_000_000: "450mbit", 38_500_000: "38.5mbit", 1_000_000_000: "1gbit", 900_000: "900kbit", 10: "10bit"} {
		if got := HumanRate(bps); got != want {
			t.Errorf("HumanRate(%d) = %s, want %s", bps, got, want)
		}
	}
}

// R-CFG-50. TestSchemaFragment_RCFG50: the schema fragment names the keys of Decode, needs both rates and refuses extra keys.
func TestSchemaFragment_RCFG50(t *testing.T) {
	f := SchemaFragment()
	props := f["properties"].(map[string]any)
	for _, k := range Keys {
		if _, ok := props[k]; !ok {
			t.Errorf("schema lacks %s", k)
		}
	}
	if len(props) != len(Keys) || f["additionalProperties"] != false || len(f["required"].([]any)) != 2 {
		t.Errorf("fragment shape: %v", strings.Join(Keys, ","))
	}
}
