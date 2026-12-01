// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"net/netip"
	"os/exec"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
)

// R-NAT-10. TestDiagnose_RNAT10_EntriesWithoutNATAreADefect: the doctor looks at the live conntrack table, not only at the rule (report-84). An entry that
// leaves the WAN from a LAN source without NAT is a defect (AL-NAT-1) naming the flows, capped, and the fix; dropped packets with no entry left are a
// warning pointing at the journal; none is OK; a missing conntrack or an unreadable table is a warning, never a pass.
func TestDiagnose_RNAT10_EntriesWithoutNATAreADefect(t *testing.T) {
	f := newFixture(t, tunnels)
	flow := func(port int) natleak.Flow {
		return natleak.Flow{Proto: "udp", Src: netip.MustParseAddr("10.20.0.50"), Dst: netip.MustParseAddr("198.51.100.7"), Sport: port, Dport: port, HasPorts: true}
	}
	var many []natleak.Flow
	for i := 0; i < 8; i++ {
		many = append(many, flow(51820+i))
	}
	for _, tc := range []struct {
		name  string
		st    NatLeakState
		err   error
		level Level
		alert string
		in    []string
	}{
		{"none", NatLeakState{Dropped: 0}, nil, OK, "", []string{"no conntrack entry leaves"}},
		{"one", NatLeakState{Report: natleak.Report{Found: []natleak.Flow{flow(51820)}}, Dropped: 4}, nil, Defect, "AL-NAT-1",
			[]string{"1 conntrack entries leave", "with a LAN source and no NAT: udp 10.20.0.50:51820 -> 198.51.100.7:51820", "dmzctl conn nat-heal", "conntrack -D"}},
		{"capped", NatLeakState{Report: natleak.Report{Found: many}}, nil, Defect, "AL-NAT-1", []string{"8 conntrack entries", "and 3 more"}},
		{"healed", NatLeakState{Dropped: 12}, nil, Warn, "AL-NAT-1", []string{"dropped 12 packets", "journalctl -t dmz-nat"}},
		{"no conntrack", NatLeakState{}, &exec.Error{Name: "conntrack", Err: exec.ErrNotFound}, Warn, "", []string{"conntrack is not installed"}},
		{"unreadable", NatLeakState{}, errors.New("conntrack -L: exit status 1: Operation not permitted"), Warn, "", []string{"cannot be read", "Operation not permitted"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var scope natleak.Scope
			fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(),
				NatLeaks: func(s natleak.Scope) (NatLeakState, error) { scope = s; return tc.st, tc.err }})
			var got []Finding
			for _, x := range fs {
				if x.Check == "nat.leak" {
					got = append(got, x)
				}
			}
			if len(got) != 1 || got[0].Level != tc.level || got[0].Alert != tc.alert {
				t.Fatalf("%+v, want one %v %q", got, tc.level, tc.alert)
			}
			for _, w := range tc.in {
				if !strings.Contains(got[0].Text, w) {
					t.Errorf("%q lacks %q", got[0].Text, w)
				}
			}
			if scope.Wan == "" || len(scope.Nets) == 0 {
				t.Errorf("scope %+v", scope)
			}
		})
	}
}
