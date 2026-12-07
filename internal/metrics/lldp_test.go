// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"os"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// TestLLDP_RLINK16_NeighbourMetric: with LLDP enabled on links, one dmz_lldp_neighbor{interface,chassis,port,system} per neighbour networkd heard, one
// dmz_lldp_link_enabled per link, and dmz_lldp_up 1; a failed networkctl is dmz_lldp_up 0 and no neighbour; a box without LLDP runs nothing and exports none.
func TestLLDP_RLINK16_NeighbourMetric(t *testing.T) {
	b, err := os.ReadFile("../lldp/testdata/networkctl-two-links.json")
	if err != nil {
		t.Fatal(err)
	}
	run := &apply.FakeRunner{}
	run.On(`^networkctl lldp --json=short`, apply.Result{Stdout: string(b)})
	sn := (&Source{Run: run, Root: t.TempDir(), LLDP: func() []string { return []string{"wan0", "lan0"} }}).Collect(context.Background())
	for _, c := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_lldp_up", nil, 1},
		{"dmz_lldp_link_enabled", []string{"interface", "wan0"}, 1},
		{"dmz_lldp_link_enabled", []string{"interface", "lan0"}, 1},
		{"dmz_lldp_neighbor", []string{"interface", "wan0", "system", "sw-core", "port", "Gi1/0/3"}, 1},
		{"dmz_lldp_neighbor", []string{"interface", "lan0", "system", "sw-a", "port", "1"}, 1},
	} {
		if v, ok := sn.Get(c.name, c.kv...); !ok || v != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.kv, v, ok, c.want)
		}
	}

	bad := &apply.FakeRunner{}
	bad.On(`^networkctl lldp --json=short`, apply.Result{Code: 1, Stderr: "Failed to connect to bus"})
	sn = (&Source{Run: bad, Root: t.TempDir(), LLDP: func() []string { return []string{"wan0"} }}).Collect(context.Background())
	if v, ok := sn.Get("dmz_lldp_up"); !ok || v != 0 {
		t.Errorf("a failed networkctl: dmz_lldp_up = %v (found %v), want 0", v, ok)
	}
	if _, ok := sn.Get("dmz_lldp_neighbor"); ok {
		t.Error("a neighbour from a failed networkctl")
	}

	off := &apply.FakeRunner{}
	sn = (&Source{Run: off, Root: t.TempDir(), LLDP: func() []string { return nil }}).Collect(context.Background())
	if _, ok := sn.Get("dmz_lldp_up"); ok {
		t.Error("LLDP off must export nothing")
	}
	if got := off.Ran("networkctl"); len(got) != 0 {
		t.Errorf("networkctl ran with LLDP off: %v", got)
	}
}
