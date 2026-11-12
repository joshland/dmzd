// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// R-HA-31, Q-HA-19: while the nodes run different dmzd builds (a rolling upgrade) AL-HA-15 is held back; once they agree it is raised again.
func TestHADriftConds_RHA31_HeldBackWhileVersionsDiffer(t *testing.T) {
	local := map[string]string{"dns": "b"}
	peer := map[string]string{"dns": "X"}
	for _, c := range []struct {
		name   string
		differ bool
		want   int
	}{{"same builds, a real drift", false, 1}, {"different builds, expected difference", true, 0}} {
		if got := HADriftConds(local, peer, nil, false, c.differ); len(got) != c.want {
			t.Errorf("%s: %+v", c.name, got)
		}
	}
}

// R-HA-31: a pair outside the N/N-1 window is AL-HA-16 (subject version) at once; inside it, or with sync off, nothing.
func TestPairSkewConds_RHA31(t *testing.T) {
	for _, c := range []struct {
		local, peer int
		off         bool
		want        int
	}{{2, 2, false, 0}, {2, 1, false, 0}, {2, 3, false, 0}, {3, 1, false, 1}, {1, 3, false, 1}, {3, 1, true, 0}} {
		got := PairSkewConds(c.local, c.peer, c.off)
		if len(got) != c.want {
			t.Errorf("%+v: %+v", c, got)
			continue
		}
		if c.want == 1 && (got[0].ID != "AL-HA-16" || got[0].Subject != "version" || got[0].For != 0 || !strings.Contains(got[0].Reason, "pair protocol skew")) {
			t.Errorf("%+v: %+v", c, got[0])
		}
	}
}
