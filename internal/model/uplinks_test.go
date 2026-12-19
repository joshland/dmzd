// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"os"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// TestMembers_RMWAN1_OrderTiersAndChecks: the WAN is member 0 with tier 1, the uplinks follow in file order with tier 2 unless set, each with its table
// and mark; a document without uplinks has no members.
func TestMembers_RMWAN1_OrderTiersAndChecks(t *testing.T) {
	validate.UplinksBuilt = true
	t.Cleanup(func() { validate.UplinksBuilt = false })
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	m := resolveText(t, string(b))
	if m.Members() != nil {
		t.Fatalf("a single-WAN document has members: %+v", m.Members())
	}
	m = resolveText(t, string(b)+"schema_version: 2\nuplinks:\n"+
		"  - {name: wan1, match: {name: enp3s0}, address: dhcp, check: {interval: 500ms, down_after: 2s, up_after: 10s}}\n"+
		"  - {name: wan2, match: {name: enp4s0}, address: 198.51.100.2/30, gateway: 198.51.100.1, tier: 3}\n")
	got := m.Members()
	if len(got) != 3 {
		t.Fatalf("members %+v", got)
	}
	for i, want := range []struct {
		name  string
		tier  int
		table int
		mark  uint32
		dhcp  bool
	}{{"wan0", 1, 200, 0x100, false}, {"wan1", 2, 201, 0x101, true}, {"wan2", 3, 202, 0x102, false}} {
		x := got[i]
		if x.Name != want.name || x.Tier != want.tier || x.Table() != want.table || x.Mark() != want.mark || x.DHCP != want.dhcp {
			t.Errorf("member %d = %+v (table %d mark %#x), want %+v", i, x, x.Table(), x.Mark(), want)
		}
	}
	if got[1].Check.Interval != 500*time.Millisecond || got[0].Check.Interval != time.Second || got[2].Gw == nil || got[2].Gw.String() != "198.51.100.1" {
		t.Errorf("checks or gateway: %+v", got)
	}
}

func resolveText(t *testing.T, s string) *Model {
	t.Helper()
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	m, err := Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}
