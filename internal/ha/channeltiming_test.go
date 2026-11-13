// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestPeerCallTimed_RHA34_TimingOnlyFromAVerifiedAnswer: the reading comes with a signed answer, also one refused as too old (the case of a drifting peer);
// a forged, unsigned or foreign answer gives none, so an attacker cannot make a reading by answering for the peer.
func TestPeerCallTimed_RHA34_TimingOnlyFromAVerifiedAnswer(t *testing.T) {
	f := newChan()
	body := []byte(`{"vrrp": "BACKUP"}`)
	signed := func(r Request, stamp int64, nonce string) Reply {
		return Reply{200, strconv.FormatInt(stamp, 10), SignResponse(f.secret, 200, body, stamp, r.Sig, nonce, "secondary"), "secondary", body}
	}
	tests := []struct {
		name       string
		reply      func(Request) Reply
		wantTiming bool
		wantErr    string
	}{
		{"in step", func(r Request) Reply { return signed(r, int64(f.now), r.Nonce) }, true, ""},
		{"peer 5 s ahead", func(r Request) Reply { return signed(r, int64(f.now)+5, r.Nonce) }, true, ""},
		{"peer 30 s behind: refused as too old, still measured", func(r Request) Reply { return signed(r, int64(f.now)-30, r.Nonce) }, true, "too old"},
		{"answer for another nonce", func(r Request) Reply { return signed(r, int64(f.now)+30, nonceA) }, false, "bad signature"},
		{"unsigned", func(r Request) Reply {
			return Reply{200, strconv.FormatInt(int64(f.now)+30, 10), "", "secondary", body}
		}, false, "bad signature"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tr := fakeTransport(func(r Request) (Reply, error) { return tc.reply(r), nil })
			_, _, tm, err := PeerCallTimed(f.secret, "primary", tr, "GET", "/state", nil, time.Second, f.clock)
			if (tm != nil) != tc.wantTiming {
				t.Fatalf("timing %+v, want one: %v", tm, tc.wantTiming)
			}
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
			if tm != nil && (tm.T2 < tm.T1) {
				t.Fatalf("T2 %v before T1 %v", tm.T2, tm.T1)
			}
		})
	}
}
