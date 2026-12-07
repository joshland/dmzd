// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
	"time"
)

const (
	hist2   = `{"ts":1796600000,"src":"ha","ev":"role","from":"none","to":"BACKUP","cause":"vrrp"}` + "\n" + `{"ts":1796653000,"src":"ha","ev":"role","from":"BACKUP","to":"MASTER","cause":"vrrp"}`
	histBkp = `{"ts":1796600000,"src":"ha","ev":"role","from":"none","to":"BACKUP","cause":"vrrp"}`
	journal = "1796599999.9 dmzd-1 dmz-ha[10]: notify BACKUP steps (ms after start, uptime 55.1): start=+0 history=+20 conntrackd=+300 done=+310\n" +
		"1796653001.2 dmzd-1 dmz-ha[22]: VRRP state: MASTER\n" +
		"1796653002.4 dmzd-1 dmz-ha[22]: notify MASTER steps (ms after start, uptime 1234.5): start=+0 history=+20 wan=+940 conntrackd=+1010 done=+1012\n"
)

// TestSince_RHA51 is the lines under `state` of `dmzctl ha status`: since when, startup or failover, and how long the last takeover's steps took.
func TestSince_RHA51(t *testing.T) {
	loc := time.UTC
	for _, tc := range []struct {
		name    string
		now     int64
		hist    string
		journal string
		want    []string
	}{
		{"no role change since boot", 1796700000, "", "", []string{"since        no role change recorded since boot"}},
		{"startup as backup, never a master", 1796700000, histBkp, "",
			[]string{"since        1 d 3 h (", "startup: the first role since boot", "takeover     none since boot"}},
		{"a failover to master, its duration in the journal", 1796653000 + 3*3600 + 25*60, hist2, journal,
			[]string{"since        3 h 25 min (", "failover: BACKUP -> MASTER", "this node became MASTER at", "3 h 25 min ago", "its steps took 1012 ms (VRRP MASTER to done)"}},
		{"a failover to master, the journal has no such line", 1796653100, hist2, "",
			[]string{"since        1 min 40 s (", "its duration is not in the journal"}},
		{"the step line of an older takeover is not this one", 1796653100, hist2,
			"1796000000.0 dmzd-1 dmz-ha[1]: notify MASTER steps (ms after start, uptime 1.0): start=+0 done=+99\n",
			[]string{"its duration is not in the journal"}},
		{"a slice event is not the node's role", 1796700000,
			histBkp + "\n" + `{"ts":1796690000,"src":"ha","ev":"role","slice":"a","from":"none","to":"MASTER","cause":"vrrp"}`, "",
			[]string{"startup: the first role since boot", "takeover     none since boot"}},
		{"maintenance is named as the cause", 1796653100,
			histBkp + "\n" + `{"ts":1796653000,"src":"ha","ev":"role","from":"MASTER","to":"FAULT","cause":"maintenance"}`, "",
			[]string{"failover: MASTER -> FAULT, maintenance"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := strings.Join(sinceLines(tc.now, loc, parseRoleEvents(tc.hist), parseTakeoverSteps(tc.journal)), "\n")
			for _, w := range tc.want {
				if !strings.Contains(got, w) {
					t.Errorf("want %q in:\n%s", w, got)
				}
			}
		})
	}
}

// TestAgo_RHA51 writes the two largest units.
func TestAgo_RHA51(t *testing.T) {
	for _, tc := range []struct {
		sec  int64
		want string
	}{{-5, "0 s"}, {37, "37 s"}, {252, "4 min 12 s"}, {3600 * 11, "11 h 0 min"}, {11*3600 + 23*60 + 7, "11 h 23 min"}, {2*86400 + 3*3600 + 59, "2 d 3 h"}} {
		if got := ago(tc.sec); got != tc.want {
			t.Errorf("ago(%d) = %q, want %q", tc.sec, got, tc.want)
		}
	}
}
