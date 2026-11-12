// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// R-HA-30, Q-HA-19: a peer on another dmzd build holds AL-HA-15 back (a rolling upgrade), and a peer outside the pair protocol window is AL-HA-16.
func TestDiagnose_RHA30_DriftHeldBackWhileVersionsDiffer(t *testing.T) {
	t.Setenv("DMZ_ROOT", t.TempDir())
	f := newFixture(t, tunnels)
	for _, c := range []struct {
		name   string
		ver    string
		proto  int
		check  string
		level  Level
		alert  string
		inText string
	}{
		{"another build, same protocol", "0.0.1-older", pairing.ProtocolVersion, "ha.drift", OK, "", "held back"},
		{"a peer that predates R-HA-30", "", 0, "ha.drift", OK, "", "held back"},
		{"a peer two protocol versions on", "9.9.9", pairing.ProtocolVersion + 2, "ha.version", Defect, "AL-HA-16", "pair protocol skew"},
	} {
		peer := func() (api.Shared, error) {
			s, _ := sharedOfFile(t, f.cfg, "dns", "different: true\n")()
			s.DmzdVersion, s.PairProtocol = c.ver, c.proto
			return s, nil
		}
		fs := Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame(), PeerShared: peer})
		var got []Finding
		for _, x := range fs {
			if x.Check == c.check {
				got = append(got, x)
			}
			if x.Alert == "AL-HA-15" {
				t.Errorf("%s: AL-HA-15 was not held back: %+v", c.name, x)
			}
		}
		if len(got) != 1 || got[0].Level != c.level || got[0].Alert != c.alert || !strings.Contains(got[0].Text, c.inText) {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}
