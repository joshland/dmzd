// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-NET-13, owner 2026-11-27 ("a persistent alert"): the daemon's alert rule looks at the live links on every collection, so AL-NET-8 holds while a NIC that the
// configuration does not name holds an address, and clears when it no longer does. The configured NICs, an idle spare and a virtual link raise nothing.
func TestNICRule_RNET13_LiveLinksRaiseAndClear(t *testing.T) {
	s, _ := newService(t)
	run := &apply.FakeRunner{}
	links := `[{"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:dd:ee:01","addr_info":[{"local":"203.0.113.2","scope":"global"}]},
		{"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:dd:ee:02","addr_info":[{"local":"10.0.0.1","scope":"global"}]},
		{"ifname":"ens21","link_type":"ether","address":"aa:bb:cc:dd:ee:21","addr_info":[]},
		{"ifname":"ens22","link_type":"ether","address":"aa:bb:cc:dd:ee:22","addr_info":[{"local":"192.0.2.50","scope":"global"}]},
		{"ifname":"wg0","link_type":"none","linkinfo":{"info_kind":"wireguard"},"addr_info":[{"local":"10.9.0.1","scope":"global"}]}]`
	run.On(`^ip -j -d addr show$`, apply.Result{Stdout: links})
	s.Observe(run, t.TempDir(), "node-a")
	got := s.nicRule()(nil, nil)
	if len(got) != 1 || got[0].ID != "AL-NET-8" || got[0].Subject != "ens22" {
		t.Fatalf("want AL-NET-8 for ens22 only: %+v", got)
	}
	run.On(`^ip -j -d addr show$`, apply.Result{Stdout: `[{"ifname":"ens22","link_type":"ether","address":"aa:bb:cc:dd:ee:22","addr_info":[]}]`})
	if got = s.nicRule()(nil, nil); len(got) != 0 {
		t.Errorf("ens22 lost its address, but the alert holds: %+v", got)
	}
}
