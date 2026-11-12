// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// R-HA-31, Q-HA-19: a push is made only when the peer's pair protocol version is within one of ours; outside it nothing is planned or applied on the peer, the error says what
// to do, and the failure is recorded with the cause version-skew (AL-HA-16).
func TestPush_RHA31_WindowN_NMinus1(t *testing.T) {
	for _, c := range []struct {
		name        string
		local, peer int
		ok          bool
	}{
		{"same", 5, 5, true},
		{"peer one behind", 5, 4, true},
		{"peer one ahead", 5, 6, true},
		{"peer two behind", 5, 3, false},
		{"peer two ahead", 5, 7, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("DMZ_ROOT", t.TempDir())
			a, b, bCfg := twoNodes(t)
			a.PairProtocol, a.PeerOverride.Protocol, b.PairProtocol = c.local, c.local, c.peer
			edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
			before, _ := os.ReadFile(bCfg)
			res, err := a.Push(context.Background(), 1)
			if c.ok {
				if err != nil || !res.Changed {
					t.Fatalf("inside the window the push goes through: %+v %v", res, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "pair protocol skew") {
				t.Fatalf("outside the window the push is refused with the skew message: %v", err)
			}
			if after, _ := os.ReadFile(bCfg); string(after) != string(before) {
				t.Error("the peer's document changed on a refused push")
			}
			r, _ := ReadSyncResults()
			if got := r["push"]; got.OK || got.Cause != "version-skew" {
				t.Errorf("the failure is not recorded as version-skew: %+v", got)
			}
		})
	}
}

// R-HA-31: the receiving side refuses plan and apply from a sender outside its window with 409 (a sender that predates the header reads as 0), and reports its own version in
// the shared sections.
func TestReceiver_RHA31_RefusesASenderOutsideTheWindow(t *testing.T) {
	t.Setenv("DMZ_ROOT", t.TempDir())
	b, _ := newService(t)
	b.PairProtocol = 3
	h := Handler(b)
	for _, c := range []struct {
		header string
		want   int
	}{{"3", 200}, {"2", 200}, {"4", 200}, {"1", 409}, {"9", 409}, {"", 409}} {
		for _, ep := range []string{"/v1/sync/plan", "/v1/sync/apply"} {
			req := httptest.NewRequest("POST", ep, strings.NewReader(`{"sections":{}}`))
			if c.header != "" {
				req.Header.Set(pairing.ProtocolHeader, c.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			skew := w.Code == 409 && strings.Contains(w.Body.String(), `"pair_skew":true`)
			if (c.want == 409) != skew {
				t.Errorf("%s with %q: want %d, got %d %s", ep, c.header, c.want, w.Code, w.Body.String())
			}
		}
	}
	sh, err := b.SharedNow()
	if err != nil || sh.PairProtocol != 3 || sh.DmzdVersion != "test" {
		t.Errorf("the shared sections do not carry the version: %+v %v", sh, err)
	}
}
