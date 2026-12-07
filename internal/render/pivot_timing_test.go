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

// R-HA-49, Q-HA-47 1B. TestNotify_RHA49_NothingToCommit: conntrackd keeps no external cache, the peer's entries are already in the kernel, so no
// state commits; the WAN pivot still runs before the MASTER step; every HA example has it.
func TestNotify_RHA49_NothingToCommit(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-6in4", "gateway-bird-ha", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary"} {
		text, ok := fileText(renderExample(t, ex), "/usr/lib/dmz/ha/notify.sh")
		if !ok {
			t.Fatalf("%s: no notify.sh", ex)
		}
		if strings.Contains(text, "$CT -c") || strings.Contains(text, "CTPID") {
			t.Errorf("%s: Q-HA-47 1B: nothing to commit, yet notify.sh commits:\n%s", ex, text)
		}
		pivot := strings.Index(text, "\ntm wan\n")
		master := strings.Index(text, "\nMASTER)\n")
		if pivot < 0 || master < 0 || pivot > master {
			t.Errorf("%s: want the pivot (%d) before the MASTER step (%d)", ex, pivot, master)
		}
	}
}
