// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
)

// birdBGP is the shape of `birdc show protocols all "dmzbgp_*"` of BIRD 3.4 (captured from the netns firewall tests): an Established session with routes, a session that is
// down with an error, and an unrelated protocol that must not be read.
const birdBGP = `BIRD 3.4.0 ready.
Name       Proto      Table      State  Since         Info
dmzbgp_core BGP        ---        up     19:24:47.388  Established
  Description:        dmz bgp core
  Created:            19:24:47.375
  BGP state:          Established
    Neighbor address: 10.10.0.2
    Neighbor AS:      64513
    Local AS:         64512
  Channel ipv4
    State:          UP
    Table:          master4
    Input filter:   dmz_rtg_bgp_in
    Routes:         2 imported, 3 exported, 2 preferred
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
      Import updates:              4          0          2          0          0          0          2
      Import withdraws:            0          0        ---          0        ---        ---          0

dmzbgp_edge-1 BGP        ---        start  19:24:47.388  Active
  Description:        dmz bgp edge-1
  BGP state:          Active
    Neighbor address: 192.0.2.9
    Neighbor AS:      64520
    Local AS:         64512
    Last error:       Socket: Connection refused
  Channel ipv4
    State:          DOWN
    Routes:         0 imported, 0 exported, 0 preferred
    Route change stats:     received   rejected   filtered    ignored   RX limit      limit   accepted
      Import updates:              0          0          0          0          0          0          0

device1    Device     ---        up     19:24:47.375
  Channel ipv4
    Routes:         9 imported, 9 exported, 9 preferred
`

// R-RTG-5: the BGP sessions are exported as metrics, one set per dmzbgp_ protocol, and only those.
func TestBGP_RRTG5_ParseAndExport(t *testing.T) {
	got := parseBirdBGP(birdBGP)
	if len(got) != 2 {
		t.Fatalf("two dmzbgp_ sessions, got %+v", got)
	}
	a, b := got[0], got[1]
	if a.name != "core" || !a.established || a.address != "10.10.0.2" || a.asn != "64513" || a.imported != 2 || a.exported != 3 || a.preferred != 2 || a.filtered != 2 {
		t.Errorf("core: %+v", a)
	}
	if b.name != "edge-1" || b.established || b.address != "192.0.2.9" || b.imported != 0 {
		t.Errorf("edge-1: %+v", b)
	}
	run := &apply.FakeRunner{}
	run.On(`^birdc show protocols all "dmzbgp_\*"$`, apply.Result{Stdout: birdBGP})
	src := &Source{Run: run, Root: t.TempDir(), BGP: func() bool { return true }}
	sn := src.Collect(context.Background())
	for _, c := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_bgp_birdc_ok", nil, 1},
		{"dmz_bgp_session_up", []string{"neighbor", "core"}, 1},
		{"dmz_bgp_session_up", []string{"neighbor", "edge-1"}, 0},
		{"dmz_bgp_routes_imported", []string{"neighbor", "core"}, 2},
		{"dmz_bgp_routes_exported", []string{"neighbor", "core"}, 3},
		{"dmz_bgp_import_filtered_total", []string{"neighbor", "core"}, 2},
	} {
		if v, ok := sn.Get(c.name, c.kv...); !ok || v != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.kv, v, ok, c.want)
		}
	}
	if !strings.Contains(sn.Text(), `dmz_bgp_neighbor_info{neighbor="core",address="10.10.0.2",asn="64513"} 1`) {
		t.Errorf("the neighbor info line is missing:\n%s", sn.Text())
	}
}

// R-RTG-5: a box without BGP never runs birdc, and a birdc that fails is a metric of its own, not silence.
func TestBGP_RRTG5_OnlyWhenConfigured(t *testing.T) {
	run := &apply.FakeRunner{}
	run.On(`^birdc `, apply.Result{Stdout: birdBGP})
	(&Source{Run: run, Root: t.TempDir()}).Collect(context.Background())
	(&Source{Run: run, Root: t.TempDir(), BGP: func() bool { return false }}).Collect(context.Background())
	if got := run.Ran("birdc"); len(got) != 0 {
		t.Errorf("birdc must not run without routing.bgp: %v", got)
	}
	bad := &apply.FakeRunner{}
	bad.On(`^birdc `, apply.Result{Code: 1, Stderr: "birdc: Unable to connect to server control socket"})
	sn := (&Source{Run: bad, Root: t.TempDir(), BGP: func() bool { return true }}).Collect(context.Background())
	if v, ok := sn.Get("dmz_bgp_birdc_ok"); !ok || v != 0 {
		t.Errorf("a failed birdc is dmz_bgp_birdc_ok 0, got %v %v", v, ok)
	}
	if _, ok := sn.Get("dmz_bgp_session_up", "neighbor", "core"); ok {
		t.Error("no session metric without an answer")
	}
}

// R-CLI-38: the pending expiries are metrics (seconds left, negative when overdue), so a switch that did not revert is visible.
func TestExpiry_RCLI38_Metrics(t *testing.T) {
	root := t.TempDir()
	st := &expiry.Store{Path: filepath.Join(root, "var/lib/dmz/expiry.json")}
	now := time.Date(2026, 11, 16, 12, 0, 0, 0, time.UTC)
	if _, err := st.Set(expiry.Monitor, "monitor", now.Add(-10*time.Minute), 5*time.Minute); err != nil { // due 5 minutes ago
		t.Fatal(err)
	}
	sn := (&Source{Root: root, Now: func() time.Time { return now }}).Collect(context.Background())
	if v, ok := sn.Get("dmz_expiry_seconds_left", "switch", "monitor", "name", "monitor"); !ok || v != -300 {
		t.Errorf("seconds left = %v %v, want -300", v, ok)
	}
	if v, ok := sn.Get("dmz_expiry_pending"); !ok || v != 1 {
		t.Errorf("pending = %v %v", v, ok)
	}
}
