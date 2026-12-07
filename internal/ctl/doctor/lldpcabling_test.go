// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/lldp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestDoctor_RLINK16_NeighbourLines: with LLDP on, the doctor names the neighbour of each link and notes a link without one (still ok, never a warning); on
// a pair it compares the two nodes' cabling (AL-LINK-3, a warning); a box that never enabled LLDP gets no line and reads nothing.
func TestDoctor_RLINK16_NeighbourLines(t *testing.T) {
	yes := true
	mod := func(ha bool) *model.Model {
		m := &model.Model{LLDP: &model.LLDP{Enabled: &yes}, Wan: &model.Wan{Link: model.Link{Name: "wan0"}}, Lans: []*model.Lan{{Link: model.Link{Name: "lan0"}}}}
		if ha {
			m.Ha = &model.Ha{}
		}
		return m
	}
	n := func(ifc, chassis, name string) lldp.Neighbour {
		return lldp.Neighbour{Iface: ifc, ChassisID: chassis, SysName: name, PortID: "7"}
	}
	read := func(ns ...lldp.Neighbour) func() ([]lldp.Neighbour, error) {
		return func() ([]lldp.Neighbour, error) { return ns, nil }
	}
	has := func(fs []Finding, check string, lvl Level, alert, text string) bool {
		for _, f := range fs {
			if f.Check == check && f.Level == lvl && f.Alert == alert && strings.Contains(f.Text, text) {
				return true
			}
		}
		return false
	}
	// standalone: a neighbour and a note
	fs := checkLLDPNeighbours(Env{LLDP: read(n("wan0", "aa", "sw-core"))}, mod(false))
	if !has(fs, "lldp.neighbours", OK, "", "wan0 hears sw-core port 7") || !has(fs, "lldp.neighbours", OK, "", "no LLDP neighbour on lan0") {
		t.Errorf("%+v", fs)
	}
	for _, f := range fs {
		if f.Level != OK {
			t.Errorf("a missing neighbour must not warn: %+v", f)
		}
	}
	// a pair with crossed cables
	fs = checkLLDPNeighbours(Env{LLDP: read(n("wan0", "aa", "a"), n("lan0", "bb", "b")), PeerLLDP: read(n("wan0", "bb", "b"), n("lan0", "aa", "a"))}, mod(true))
	if !has(fs, "lldp.pair", Warn, "AL-LINK-3", "crossed") {
		t.Errorf("%+v", fs)
	}
	// a pair that agrees
	fs = checkLLDPNeighbours(Env{LLDP: read(n("wan0", "aa", "a")), PeerLLDP: read(n("wan0", "aa", "a"))}, mod(true))
	if !has(fs, "lldp.pair", OK, "", "compatible") {
		t.Errorf("%+v", fs)
	}
	// the peer cannot be read: a warning without an alert id
	fs = checkLLDPNeighbours(Env{LLDP: read(), PeerLLDP: func() ([]lldp.Neighbour, error) { return nil, errors.New("peer down") }}, mod(true))
	if !has(fs, "lldp.pair", Warn, "", "peer down") {
		t.Errorf("%+v", fs)
	}
	// networkctl fails
	fs = checkLLDPNeighbours(Env{LLDP: func() ([]lldp.Neighbour, error) { return nil, errors.New("no bus") }}, mod(false))
	if !has(fs, "lldp.neighbours", Warn, "", "no bus") {
		t.Errorf("%+v", fs)
	}
	// off: nothing, and nothing read
	off := mod(true)
	off.LLDP = nil
	called := false
	fs = checkLLDPNeighbours(Env{LLDP: func() ([]lldp.Neighbour, error) { called = true; return nil, nil }}, off)
	if len(fs) != 0 || called {
		t.Errorf("LLDP off: %+v (read: %v)", fs, called)
	}
}
