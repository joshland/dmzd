// SPDX-License-Identifier: GPL-2.0-only

package ctstat

import (
	"strings"
	"testing"
)

// TestShort_RHA36: the standby is short of flows only when the active node has at least MinActive and the standby holds under MinPercent of them;
// the field case of report-81 (146 of about 700) is short, a healthy pair and a small table are not.
func TestShort_RHA36(t *testing.T) {
	tests := []struct {
		standby, active int
		short           bool
	}{
		{146, 700, true},  // report-81
		{0, 100, true},    // a standby that holds nothing
		{690, 700, false}, // healthy
		{350, 700, false}, // exactly half
		{349, 700, true},
		{0, 99, false},      // a small table is never compared
		{800, 700, false},   // the standby may hold more for a moment
		{0, 0, false},       // nothing to hold
		{40, 2000, true},    // far below
		{1000, 2000, false}, // half
	}
	for _, tc := range tests {
		short, why := Short(tc.standby, tc.active)
		if short != tc.short {
			t.Errorf("Short(%d, %d) = %v, want %v", tc.standby, tc.active, short, tc.short)
		}
		if short && !strings.Contains(why, "holds") {
			t.Errorf("Short(%d, %d): reason %q", tc.standby, tc.active, why)
		}
	}
}

// TestParse_RHA36 reads both caches of `conntrackd -s` (the parse R-HA-27 rests on, moved here so the API reads the same numbers).
func TestParse_RHA36(t *testing.T) {
	out := "cache internal:\ncurrent active connections:\t 7\nconnections created: 9\tfailed: 1\n\ncache external:\ncurrent active connections:\t 40\nconnections created: 50\tfailed: 2\n"
	if got, want := Parse(out), (Stats{Internal: 7, External: 40, Failed: 3}); got != want {
		t.Errorf("got %+v want %+v", got, want)
	}
}

// TestHeld_RHA36_QHA47 is R-HA-36 under Q-HA-47 1B: without an external cache the peer's flows are the kernel table less this node's own; a node with
// an external cache (a release before 1B, a rolling upgrade) is counted by it as before.
func TestHeld_RHA36_QHA47(t *testing.T) {
	for _, c := range []struct {
		name string
		s    Stats
		want int
	}{
		{"external cache", Stats{Internal: 10, External: 700, Kernel: 12}, 700},
		{"no external cache", Stats{Internal: 10, External: 0, Kernel: 710}, 700},
		{"kernel not read", Stats{Internal: 10}, 0},
		{"kernel below internal", Stats{Internal: 10, Kernel: 8}, 0},
	} {
		if got := c.s.Held(); got != c.want {
			t.Errorf("%s: Held() = %d, want %d", c.name, got, c.want)
		}
	}
}
