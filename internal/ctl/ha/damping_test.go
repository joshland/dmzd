// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
	"time"
)

// R-HA-25 rule 6: `dmzctl ha status` shows raw and damped state, the penalty, the flaps, the time to reuse and the alarm.
func TestStatusShared_RHA25_ShowsRawDampedAndAlarms(t *testing.T) {
	e := sharedEnv(t)
	now := time.Now()
	e.freeze(now)
	guardFile(e, now, func(d map[string]any) {
		d["damping"] = map[string]any{
			"paths": []any{
				map[string]any{"path": "ha_link", "class": "ha_link", "raw": true, "damped": false, "flapping": true, "penalty": 2100.5, "flaps": 3, "time_to_reuse": 16.4, "hold_up_left": 0},
				map[string]any{"path": "peer_lan", "class": "heartbeat", "raw": true, "damped": false, "flapping": false, "penalty": 900, "flaps": 1, "time_to_reuse": 0, "hold_up_left": 2.2},
				map[string]any{"path": "ll:ha0", "class": "heartbeat", "raw": false, "damped": false, "flapping": false, "penalty": 0, "flaps": 0, "time_to_reuse": 0, "hold_up_left": 0},
			},
			"fail_safe": true,
			"rolerate":  map[string]any{"changes": 4, "n": 4, "window": 600, "tripped": true, "until": float64(now.Unix()) + 1800},
			"alarms":    []any{map[string]any{"id": "AL-HA-25", "subject": "ha_link"}, map[string]any{"id": "AL-HA-30", "subject": "role changes"}},
		}
	})
	if rc := e.ctl("status"); rc != 0 {
		t.Fatalf("rc %d %s", rc, e.err)
	}
	for _, want := range []string{
		"  path       ha_link      raw up   damped DOWN penalty 2100, 3 drops, FLAPPING: held not-up, 16 s to reuse\n",
		"  path       peer_lan     raw up   damped DOWN penalty 900, 1 drops, in hold-up, 2 s to go\n",
		"  path       ll:ha0       raw DOWN damped DOWN penalty 0, 0 drops\n",
		"  fail-safe  no path is trusted",
		"  role rate  TRIPPED, this node does not initiate takeback until ",
		"`dmzctl ha rate-reset` clears it)\n",
		"  ALARM      AL-HA-25: ha_link\n", "  ALARM      AL-HA-30: role changes\n",
	} {
		if !strings.Contains(e.out.String(), want) {
			t.Errorf("lacks %q:\n%s", want, e.out)
		}
	}
	// a quiet guard: the role rate line, no alarm
	guardFile(e, now, func(d map[string]any) {
		d["damping"] = map[string]any{"paths": []any{}, "fail_safe": false, "rolerate": map[string]any{"changes": 1, "n": 4, "window": 600, "tripped": false}, "alarms": []any{}}
	})
	e.out.Reset()
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "  role rate  1 of 4 in the last 600 s\n") || strings.Contains(e.out.String(), "ALARM") {
		t.Fatalf("rc %d\n%s", rc, e.out)
	}
}

// R-HA-30: `dmzctl ha rate-reset` is one guard request.
func TestRateReset_RHA30_AsksTheGuard(t *testing.T) {
	e := sharedEnv(t)
	g := &fakeGuard{answers: []string{"{\"ok\": true, \"message\": \"role-change counter reset\"}\n"}}
	g.install(t)
	if rc := e.ctl("rate-reset"); rc != 0 || e.out.String() != "role-change counter reset\n" {
		t.Fatalf("rc %d %q %q", rc, e.out, e.err)
	}
	if len(g.seen) != 1 || g.seen[0] != "{\"cmd\":\"ratelimit\",\"reset\":true}\n" {
		t.Fatalf("requests %q", g.seen)
	}
}

// Q-HA-29 (owner, 2026-11-17: "q-ha-29: yes", option A): `dmzctl ha rate-reset` works on every HA node, a VIP pair included. The guard of a VIP pair counts the role changes and raises
// AL-HA-30 as the shared-WAN guard does (R-HA-30, R-HA-33), the doctor tells the operator to run the command, and rig runs 497, 510 and 528 showed it refused with "needs
// ha.wan.shared", so the alarm could only end with its 30 minute cool-down. A node with no HA is still refused, and a node whose guard is not running says so.
func TestRateReset_QHA29_WorksOnAVIPPair(t *testing.T) {
	vip := newEnv(t, "gateway-ha-vpn.yml")
	g := &fakeGuard{answers: []string{"{\"ok\": true, \"message\": \"role-change counter reset\"}\n"}}
	g.install(t)
	if rc := vip.ctl("rate-reset"); rc != 0 || vip.out.String() != "role-change counter reset\n" {
		t.Fatalf("a VIP pair must reset the limiter: rc %d %q %q", rc, vip.out, vip.err)
	}
	if len(g.seen) != 1 || g.seen[0] != "{\"cmd\":\"ratelimit\",\"reset\":true}\n" {
		t.Fatalf("requests %q", g.seen)
	}
	none := newEnv(t, "gateway-standalone.yml")
	if rc := none.ctl("rate-reset"); rc != 1 || !strings.Contains(none.err.String(), "needs HA") {
		t.Fatalf("a node without HA is refused with a reason: rc %d %q", rc, none.err)
	}
}
