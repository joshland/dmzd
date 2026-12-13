// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-HA-48. TestPivotTiming_RHA48_StepsAreLoggedWithoutAFork: notify.sh and wan.sh mark each step of a pivot with a read of /proc/uptime (a builtin, no fork) and log
// one line with every mark in milliseconds after the first, in the order the work is done.
func TestPivotTiming_RHA48_StepsAreLoggedWithoutAFork(t *testing.T) {
	order := func(t *testing.T, what, text string, marks ...string) {
		t.Helper()
		last := -1
		for _, m := range marks {
			i := strings.Index(text, "\n"+m+"\n")
			if i < 0 {
				t.Errorf("%s lacks the line %q", what, m)
				continue
			}
			if i < last {
				t.Errorf("%s: %q is out of order", what, m)
			}
			last = i
		}
	}
	for _, tc := range []struct {
		ex, file string
		marks    []string
	}{
		{"gateway-ha-shared-wan", "/usr/lib/dmz/ha/notify.sh", []string{"tm start", "tm history", "tm wan", "tm conntrackd", "tm done", "steps"}},
		{"gateway-bird-ha", "/usr/lib/dmz/ha/notify.sh", []string{"tm start", "tm history", "tm wan", "tm conntrackd", "tm done", "steps"}},
		{"gateway-ha-shared-wan", "/usr/lib/dmz/ha/wan.sh", []string{"    tm start", "    tm macvlan", "    tm up", "            tm addr", "            tm route", "            tm neigh", "    tm launched", "    tm dhcpcd", "    steps"}},
	} {
		text, ok := fileText(renderExample(t, tc.ex), tc.file)
		if !ok {
			t.Fatalf("%s: no %s", tc.ex, tc.file)
		}
		order(t, tc.ex+" "+tc.file, text, tc.marks...)
		if !strings.Contains(text, `tm() { read tu _ < /proc/uptime; TL="$TL $1=$tu"; }`) {
			t.Errorf("%s %s: tm must be a builtin read of /proc/uptime, no command substitution", tc.ex, tc.file)
		}
		if !strings.Contains(text, "steps (ms after start, uptime") {
			t.Errorf("%s %s: the steps line is missing", tc.ex, tc.file)
		}
	}
}

// R-HA-49, Q-HA-59 A (back from Q-HA-47 1B, report-136). TestNotify_RHA49_CommitRunsBesideThePivot: on a MASTER step the conntrackd commit is started in the background before the WAN pivot, the pivot runs,
// and the MASTER branch waits for the commit, then heals; only MASTER starts it; every HA example has the order.
func TestNotify_RHA49_CommitRunsBesideThePivot(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-6in4", "gateway-bird-ha", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		text, ok := fileText(renderExample(t, ex), "/usr/lib/dmz/ha/notify.sh")
		if !ok {
			t.Fatalf("%s: no notify.sh", ex)
		}
		start := strings.Index(text, `if [ "$STATE" = MASTER ]; then $CT -c & CTPID=$!; fi`)
		pivot := strings.Index(text, "\ntm wan\n")
		wait := strings.Index(text, `wait "$CTPID" ||`)
		heal := strings.Index(text, "nat-heal")
		if start < 0 || pivot < 0 || wait < 0 || !(start < pivot && pivot < wait) {
			t.Errorf("%s: want commit started (%d), then the pivot (%d), then the wait (%d)", ex, start, pivot, wait)
		}
		if heal >= 0 && heal < wait {
			t.Errorf("%s: the heal runs before the commit has finished", ex)
		}
		if strings.Count(text, "$CT -c") != 1 {
			t.Errorf("%s: the commit must be started exactly once:\n%s", ex, text)
		}
	}
}
