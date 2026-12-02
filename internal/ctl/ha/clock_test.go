// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
	"time"
)

// R-HA-34: `dmzctl ha status` shows the peer's clock offset from the guard's status, one line per source, and the alarm; without a reading it prints
// nothing about the clock.
func TestStatus_RHA34_ShowsThePeerClockOffsetAndTheAlarm(t *testing.T) {
	e := sharedEnv(t)
	now := time.Now()
	e.freeze(now)
	guardFile(e, now, func(d map[string]any) {
		d["clock"] = map[string]any{
			"offset": 4.987, "raise_at": 2, "clear_below": 1,
			"sources": []any{
				map[string]any{"source": "channel", "offset": 4.987, "last": 5.1, "samples": 12, "age": 0.4, "fresh": true, "raised": true, "rtt": 0.004},
				map[string]any{"source": "ll:ha0", "offset": 0, "last": 0, "samples": 9, "age": 90, "fresh": false, "raised": false},
			},
			"alarms": []any{map[string]any{"id": "AL-HA-31", "subject": "channel"}},
		}
	})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	for _, want := range []string{
		"clock        peer 5.0 s ahead of this node (an error from 2 s, cleared below 1 s)\n",
		"  clock src  channel      +4.987 s, 12 readings, round trip 4 ms, DRIFT\n",
		"  clock src  ll:ha0       no reading for 90 s\n",
		"  ALARM      AL-HA-31: peer clock drift, channel\n",
	} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.out)
		}
	}
	guardFile(e, now, nil)
	e.out.Reset()
	if rc := e.ctl("status"); rc != 0 || strings.Contains(e.out.String(), "clock ") {
		t.Fatalf("rc %d, a status without a reading mentions the clock:\n%s", rc, e.out)
	}
}

// R-SW-31 (contract ha-lease 9.4): `dmzctl ha status` prints the witness, lease and failover lines from the guard's `witness` object, and nothing without one.
func TestStatus_RSW31_ShowsTheWitnessLinesOnlyWithAWitness(t *testing.T) {
	e := sharedEnv(t)
	now := time.Now()
	e.freeze(now)
	guardFile(e, now, func(d map[string]any) {
		d["witness"] = map[string]any{"state": "unreachable", "since_s": 17, "holder": "primary", "epoch": 7, "remaining_ms": 0, "renewals": 40, "failures": 3, "fence": 0,
			"failover": map[string]any{"allowed": false, "reason": "witness unreachable"}}
	})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	for _, want := range []string{"witness:  unreachable (since 17 s)\n", "lease:    holder primary, epoch 7\n", "failover: blocked (witness unreachable)\n"} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.out)
		}
	}
	guardFile(e, now, nil)
	e.out.Reset()
	if rc := e.ctl("status"); rc != 0 || strings.Contains(e.out.String(), "witness:") || strings.Contains(e.out.String(), "failover:") {
		t.Fatalf("rc %d, a status without a witness mentions one:\n%s", rc, e.out)
	}
}
