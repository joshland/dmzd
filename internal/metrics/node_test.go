// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// A guard status file as dmz-ha-guard writes it (spec 11.10.3), trimmed to what the exporter reads.
const guardJSON = `{"phase":"ready","hold":false,"reason":"","syncing":null,"ready":true,"ready_since":1700000000.0,"mode":"delay","delay":60,"delay_base":60,"window":null,
"takebacks":1,"max":2,"period":3600,"blocked":null,"failed":2,"time":1700000100.0,"wan_present":true,"holder":"self",
"ll_paths":[{"interface":"ens20","up":true,"last_seen":1700000099.0,"peer_ll":"fe80::2","drops":3,"reason":"","pin":"pinned"},{"interface":"ens21","up":false,"last_seen":1700000000.0,"peer_ll":null,"drops":0,"reason":"silent","pin":"silent"}],
"damping":{"paths":[{"path":"ll:ens21","class":"heartbeat","raw":false,"damped":true,"flapping":true,"penalty":2500,"flaps":4,"time_to_reuse":30,"hold_up_left":0}],"fail_safe":false,
"rolerate":{"changes":2,"n":3,"window":600,"tripped":false,"until":null},"alarms":[{"id":"AL-HA-25","subject":"ll:ens21"}]},
"clock":{"offset":0.25,"raise_at":2,"clear_below":1,"sources":[]},"lease":{"address":"100.64.0.2","gateway":"100.64.0.1","expires":1700003700.0}}`

// The HA guard's status file is exported: the phase, readiness, counters, paths, damping, the alarms and the clock; the file's age says whether the guard runs.
func TestHAGuard_Metrics(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
		t.Fatal(err)
	}
	write := func() {
		if err := os.WriteFile(filepath.Join(root, "run/dmz/ha.guard"), []byte(guardJSON), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// no file (no HA): nothing of it
	if _, ok := (&Source{Root: root}).Collect(context.Background()).Get("dmz_ha_guard_up"); ok {
		t.Error("a box without a guard file exports no guard metric")
	}
	write()
	now := time.Unix(1700000110, 0)
	sn := (&Source{Root: root, Now: func() time.Time { return now }}).Collect(context.Background())
	for _, c := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_ha_guard_up", nil, 1}, {"dmz_ha_guard_status_age_seconds", nil, 10},
		{"dmz_ha_guard_phase", []string{"phase", "ready"}, 1}, {"dmz_ha_guard_phase", []string{"phase", "listen"}, 0},
		{"dmz_ha_guard_ready", nil, 1}, {"dmz_ha_guard_takebacks", nil, 1}, {"dmz_ha_guard_takeback_failed", nil, 2}, {"dmz_ha_guard_delay_seconds", nil, 60},
		{"dmz_ha_wan_present", nil, 1}, {"dmz_ha_wan_holder", []string{"holder", "self"}, 1},
		{"dmz_ha_guard_path_up", []string{"interface", "ens20"}, 1}, {"dmz_ha_guard_path_up", []string{"interface", "ens21"}, 0}, {"dmz_ha_guard_path_drops", []string{"interface", "ens20"}, 3},
		{"dmz_ha_guard_path_last_seen_seconds", []string{"interface", "ens20"}, 11},
		{"dmz_ha_path_flapping", []string{"path", "ll:ens21", "class", "heartbeat"}, 1}, {"dmz_ha_path_penalty", []string{"path", "ll:ens21", "class", "heartbeat"}, 2500},
		{"dmz_ha_rolerate_changes", nil, 2}, {"dmz_ha_rolerate_tripped", nil, 0}, {"dmz_ha_guard_alarm", []string{"id", "AL-HA-25", "subject", "ll:ens21"}, 1},
		{"dmz_ha_peer_clock_offset_seconds", nil, 0.25}, {"dmz_ha_lease_seconds_left", nil, 3590},
	} {
		if v, ok := sn.Get(c.name, c.kv...); !ok || v != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.kv, v, ok, c.want)
		}
	}
	// a stale file: the guard stopped
	old := (&Source{Root: root, Now: func() time.Time { return now.Add(time.Hour) }}).Collect(context.Background())
	if v, _ := old.Get("dmz_ha_guard_up"); v != 0 {
		t.Errorf("a file an hour old means the guard is not running: %v", v)
	}
}

const (
	chronyTracking = "A29FC801,time.cloudflare.com,3,1699999999.1,-0.000123456,0.0001,0.0002,1.2,0.01,0.05,0.020,0.01,64.0,Normal\n"
	chronySources  = "^,*,time.cloudflare.com,2,6,377,12,0.0,0.0,0.0\n^,-,2.pool.ntp.org,2,6,0,12,0.0,0.0,0.0\n"
)

// R-TIME-13: chronyc is read when the config has a time section: synchronised, stratum, offset (absolute), root delay, sources and the reachable ones; an unsynchronised clock and an
// orphan fallback are 0; a chronyd that does not answer is dmz_chrony_up 0; a box without a time section never runs chronyc.
func TestChrony_Metrics(t *testing.T) {
	run := &apply.FakeRunner{}
	run.On(`^chronyc -c tracking$`, apply.Result{Stdout: chronyTracking})
	run.On(`^chronyc -c sources$`, apply.Result{Stdout: chronySources})
	sn := (&Source{Run: run, Root: t.TempDir(), Chrony: func() bool { return true }}).Collect(context.Background())
	for name, want := range map[string]float64{"dmz_chrony_up": 1, "dmz_chrony_synchronised": 1, "dmz_chrony_stratum": 3, "dmz_chrony_sources": 2, "dmz_chrony_sources_reachable": 1, "dmz_chrony_root_delay_seconds": 0.02} {
		if v, ok := sn.Get(name); !ok || v != want {
			t.Errorf("%s = %v (found %v), want %v", name, v, ok, want)
		}
	}
	if v, _ := sn.Get("dmz_chrony_offset_seconds"); v != 0.000123456 {
		t.Errorf("the offset is absolute: %v", v)
	}
	for _, tr := range []string{"00000000,,0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Not synchronised\n", "7F7F0101,,10,1699999999.1,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0,Normal\n"} {
		r := &apply.FakeRunner{}
		r.On(`^chronyc -c tracking$`, apply.Result{Stdout: tr})
		r.On(`^chronyc -c sources$`, apply.Result{})
		if v, _ := (&Source{Run: r, Root: t.TempDir(), Chrony: func() bool { return true }}).Collect(context.Background()).Get("dmz_chrony_synchronised"); v != 0 {
			t.Errorf("%q is not synchronised", strings.SplitN(tr, ",", 2)[0])
		}
	}
	bad := &apply.FakeRunner{}
	bad.On(`^chronyc`, apply.Result{Code: 1, Stderr: "506 Cannot talk to daemon"})
	if v, ok := (&Source{Run: bad, Root: t.TempDir(), Chrony: func() bool { return true }}).Collect(context.Background()).Get("dmz_chrony_up"); !ok || v != 0 {
		t.Errorf("chronyd down: %v %v", v, ok)
	}
	none := &apply.FakeRunner{}
	(&Source{Run: none, Root: t.TempDir()}).Collect(context.Background())
	for _, c := range none.Ran("chronyc") {
		t.Errorf("chronyc must not run without a time section: %s", c)
	}
}

const ospfNeighbors = `BIRD 3.4.0 ready.
dmz_ospf:
Router ID       Pri          State      DTime   Interface  Router IP
10.0.0.2          1     Full/BDR     00:00:34   ens19      10.10.0.2
10.0.0.3          1   ExStart/-     00:00:38   ens20      10.20.0.3
`

// R-RTG-1: the OSPF neighbors are exported: each adjacency (1 when Full), the counts and the configured interfaces; only when the config runs OSPF.
func TestOSPF_Metrics(t *testing.T) {
	nb := parseOSPFNeighbors(ospfNeighbors)
	if len(nb) != 2 || nb[0].routerID != "10.0.0.2" || !nb[0].full || nb[0].iface != "ens19" || nb[1].full || nb[1].state != "ExStart/-" {
		t.Fatalf("%+v", nb)
	}
	run := &apply.FakeRunner{}
	run.On(`^birdc show ospf neighbors$`, apply.Result{Stdout: ospfNeighbors})
	sn := (&Source{Run: run, Root: t.TempDir(), OSPF: func() int { return 2 }}).Collect(context.Background())
	for name, want := range map[string]float64{"dmz_ospf_interfaces": 2, "dmz_ospf_birdc_ok": 1, "dmz_ospf_neighbors": 2, "dmz_ospf_neighbors_full": 1} {
		if v, ok := sn.Get(name); !ok || v != want {
			t.Errorf("%s = %v (found %v), want %v", name, v, ok, want)
		}
	}
	if v, ok := sn.Get("dmz_ospf_neighbor_full", "router_id", "10.0.0.3", "interface", "ens20"); !ok || v != 0 {
		t.Errorf("the ExStart neighbor is not Full: %v %v", v, ok)
	}
	none := &apply.FakeRunner{}
	(&Source{Run: none, Root: t.TempDir(), OSPF: func() int { return 0 }}).Collect(context.Background())
	if got := none.Ran("birdc"); len(got) != 0 {
		t.Errorf("birdc must not run without OSPF: %v", got)
	}
}

// R-HA-25 (report-85): dmz_ha_path_damped is 1 only when the path is up (raw) and damping holds it not-up; a trusted path and a
// down path are 0. The guard's `damped` field is the damped state (true = trusted up), the opposite sense of the metric's name.
func TestHAGuard_RHA25_PathDampedMeansHeldNotUp(t *testing.T) {
	for _, c := range []struct {
		name       string
		raw, state bool
		want       float64
	}{
		{"up and trusted", true, true, 0},
		{"up but held", true, false, 1},
		{"down", false, false, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
				t.Fatal(err)
			}
			doc := `{"phase":"ready","time":1700000100.0,"damping":{"paths":[{"path":"ha_link","class":"ha_link","raw":` + strconv.FormatBool(c.raw) +
				`,"damped":` + strconv.FormatBool(c.state) + `,"flapping":false,"penalty":0}],"rolerate":{"changes":0,"tripped":false},"alarms":[]}}`
			if err := os.WriteFile(filepath.Join(root, "run/dmz/ha.guard"), []byte(doc), 0o644); err != nil {
				t.Fatal(err)
			}
			sn := (&Source{Root: root, Now: func() time.Time { return time.Unix(1700000110, 0) }}).Collect(context.Background())
			if v, ok := sn.Get("dmz_ha_path_damped", "path", "ha_link", "class", "ha_link"); !ok || v != c.want {
				t.Errorf("raw %v damped state %v: dmz_ha_path_damped = %v (found %v), want %v", c.raw, c.state, v, ok, c.want)
			}
		})
	}
}
