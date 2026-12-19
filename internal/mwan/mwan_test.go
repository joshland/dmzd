// SPDX-License-Identifier: GPL-2.0-only

package mwan

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestDecodeCheck_RMWAN2 covers the check section: the defaults, every key, and each refusal.
func TestDecodeCheck_RMWAN2(t *testing.T) {
	for _, tc := range []struct {
		name, yml string
		want      Check
		err       string
	}{
		{"absent", "", DefaultCheck(), ""},
		{"empty", "c: {}\n", DefaultCheck(), ""},
		{"all keys", "c: {targets: [public, 192.0.2.9], interval: 500ms, down_after: 2s, up_after: 1m}\n", Check{[]string{"public", "192.0.2.9"}, 500 * time.Millisecond, 2 * time.Second, time.Minute}, ""},
		{"unknown key", "c: {weight: 1}\n", Check{}, "x.weight: unknown key"},
		{"bad target", "c: {targets: [nowhere]}\n", Check{}, `x.targets: "nowhere" is not gateway`},
		{"interval too short", "c: {interval: 100ms}\n", Check{}, "x.interval: must be a duration from 200ms to 1m0s"},
		{"down_after under two intervals", "c: {interval: 2s, down_after: 3s}\n", Check{}, "x.down_after: must be at least twice the interval"},
		{"up_after under down_after", "c: {down_after: 10s, up_after: 5s}\n", Check{}, "x.up_after: must be at least down_after"},
		{"not a mapping", "c: 5\n", Check{}, "x: must be a mapping"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var v any
			if tc.yml != "" {
				doc, err := config.Parse([]byte(tc.yml))
				if err != nil {
					t.Fatal(err)
				}
				v, _ = doc.(*config.Map).Get("c")
			}
			got, errs := DecodeCheck("x", v)
			if tc.err != "" {
				if !strings.Contains(strings.Join(errs, "; "), tc.err) {
					t.Errorf("errs %q, want %q", errs, tc.err)
				}
				return
			}
			if len(errs) > 0 || strings.Join(got.Targets, ",") != strings.Join(tc.want.Targets, ",") || got.Interval != tc.want.Interval || got.DownAfter != tc.want.DownAfter || got.UpAfter != tc.want.UpAfter {
				t.Errorf("got %+v %q, want %+v", got, errs, tc.want)
			}
		})
	}
}

// TestNumbering_RMWAN3: member i has table 200+i and mark 0x100+i.
func TestNumbering_RMWAN3(t *testing.T) {
	if Table(0) != 200 || Table(3) != 203 || Mark(0) != 0x100 || Mark(14) != 0x10e {
		t.Errorf("table/mark numbering changed")
	}
}

// TestChoose_RMWAN7: the lowest tier with a member up wins, only its members that are up; none up anywhere: the whole lowest tier.
func TestChoose_RMWAN7(t *testing.T) {
	ms := []Member{{"wan0", 1, 0x100}, {"wan1", 2, 0x101}, {"wan2", 2, 0x102}, {"wan3", 3, 0x103}}
	names := func(a []Member) string {
		var s []string
		for _, x := range a {
			s = append(s, x.Name)
		}
		return strings.Join(s, ",")
	}
	for _, tc := range []struct {
		up   []bool
		want string
	}{
		{[]bool{true, true, true, true}, "wan0"},
		{[]bool{false, true, true, true}, "wan1,wan2"},
		{[]bool{false, false, true, true}, "wan2"},
		{[]bool{false, false, false, true}, "wan3"},
		{[]bool{false, false, false, false}, "wan0"},
		{[]bool{true, false, false, false}, "wan0"},
	} {
		if got := names(Choose(ms, tc.up)); got != tc.want {
			t.Errorf("up %v: %s, want %s", tc.up, got, tc.want)
		}
	}
}

// TestPickRule_RMWAN7: one member is its mark; several share by a hash of the client's address.
func TestPickRule_RMWAN7(t *testing.T) {
	if got := PickRule([]Member{{"wan1", 2, 0x101}}, "selector"); got != `ct mark set 0x101 comment "uplink pick: wan1 (selector)"` {
		t.Errorf("one: %s", got)
	}
	if got := PickRule([]Member{{"wan1", 2, 0x101}, {"wan2", 2, 0x102}}, "rendered"); got != `ct mark set jhash ip saddr mod 2 map { 0 : 0x101, 1 : 0x102 } comment "uplink pick: wan1, wan2 (rendered)"` {
		t.Errorf("two: %s", got)
	}
}
