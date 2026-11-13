// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"
)

// chronyc -c tracking: refid, name, stratum, ref time, system offset, last offset, rms, freq, resid, skew, root delay, root disp, interval, leap.
const (
	trackSynced = "A29FC801,time.cloudflare.com,3,1699999999.1,0.000123456,0.0001,0.0002,1.2,0.01,0.05,0.02,0.01,64.0,Normal"
	trackUnsync = "00000000,,0,0.0,0.000000000,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,Not synchronised"
	trackLocal  = "7F7F0101,,10,1699999999.1,0.0,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0,Normal"
	trackOff    = "A29FC801,time.cloudflare.com,3,1699999999.1,1.250000000,0.0,0.0,0.0,0.0,0.0,0.0,0.0,64.0,Normal"
	sourcesOne  = "^,*,time.cloudflare.com,2,6,377,12,0.0,0.0,0.0\n^,-,2.pool.ntp.org,2,6,0,12,0.0,0.0,0.0\n"
)

// R-TIME-13: the doctor reads chronyc and says whether the clock is synchronised to a real source; unsynchronised and serving only the local clock are
// defects with AL-TIME-1; a large offset is a warning; a chronyd that cannot be reached is a warning; a schema 1 document is not checked.
func TestDiagnose_RTIME13_ClockSynchronised(t *testing.T) {
	f := newFixture(t, "")
	cases := []struct {
		name     string
		tracking string
		err      error
		check    string
		level    Level
		alert    string
		inText   string
	}{
		{"synchronised", trackSynced, nil, "time.sync", OK, "", "1 of 2 sources answered"},
		{"not synchronised", trackUnsync, nil, "time.sync", Defect, "AL-TIME-1", "not synchronised"},
		{"only the local clock", trackLocal, nil, "time.sync", Defect, "AL-TIME-1", "orphan fallback"},
		{"large offset", trackOff, nil, "time.sync", Warn, "", "1.250 s off"},
		{"chronyd unreachable", "", errors.New("506 Cannot talk to daemon"), "time.chrony", Warn, "", "506 Cannot talk to daemon"},
		{"garbled", "x,y", nil, "time.chrony", Warn, "", "unreadable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			chronyc := func(args ...string) (string, error) {
				if args[len(args)-1] == "tracking" {
					return c.tracking + "\n", c.err
				}
				return sourcesOne, c.err
			}
			var got []Finding
			for _, x := range Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame(), Chronyc: chronyc}) {
				if strings.HasPrefix(x.Check, "time.") {
					got = append(got, x)
				}
			}
			if len(got) != 1 || got[0].Check != c.check || got[0].Level != c.level || got[0].Alert != c.alert || !strings.Contains(got[0].Text, c.inText) {
				t.Errorf("%+v", got)
			}
		})
	}
	// without the runner (an older caller, a test) nothing is asked
	for _, x := range Diagnose(Env{ConfigPath: f.cfg, PeerKeys: peerSame()}) {
		if strings.HasPrefix(x.Check, "time.") {
			t.Errorf("time check without chronyc: %+v", x)
		}
	}
}

// R-TIME-13: chrony stays synchronised for a long while after its sources stop answering; the doctor warns (no alert) as soon as none of them does.
func TestTimeFindings_RTIME13_NoSourceAnswers(t *testing.T) {
	none := "0 of 2 sources answered"
	got := timeFindings(trackSynced, none)
	if len(got) != 1 || got[0].Level != Warn || got[0].Alert != "" || !strings.Contains(got[0].Text, "no source answers") {
		t.Errorf("%+v", got)
	}
	if got := timeFindings(trackSynced, "1 of 2 sources answered"); got[0].Level != OK {
		t.Errorf("one source answering is fine: %+v", got)
	}
}
