// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/json"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

// R-API-17: GET /v1/sync/status carries the digest of each shared section on both nodes, both builds, and the skew refusal outside the window.
func TestSyncStatus_RAPI17_SectionsAndVersions(t *testing.T) {
	for _, tc := range []struct {
		name      string
		editA     bool // change a shared section on node a
		peerProto int  // node b's pair protocol (0: this build's)
		differ    []string
		skew      bool
	}{
		{name: "equal"},
		{name: "the firewall differs", editA: true, differ: []string{"firewall"}},
		{name: "outside the window", peerProto: pairing.ProtocolVersion + 2, skew: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, _ := twoNodes(t)
			a.Version, b.Version = "2.0.37", "2.0.37"
			if tc.peerProto != 0 {
				b.PairProtocol = tc.peerProto
			}
			if tc.editA {
				edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
			}
			st, err := a.SyncStatus(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if st.InSync != (len(tc.differ) == 0) {
				t.Errorf("in_sync %v, want the sections %v to differ", st.InSync, tc.differ)
			}
			for _, n := range SharedSections {
				d, ok := st.Sections[n]
				if !ok {
					continue
				}
				want := true
				for _, x := range tc.differ {
					want = want && x != n
				}
				if d.Equal != want || (d.Local == d.Peer) != want || d.Local == "" {
					t.Errorf("section %s: %+v, want equal %v", n, d, want)
				}
			}
			if _, ok := st.Sections["firewall"]; !ok {
				t.Errorf("no firewall digest: %+v", st.Sections)
			}
			if st.PairProtocol != pairing.ProtocolVersion || st.DmzdVersion != "2.0.37" || st.PeerDmzdVersion != "2.0.37" {
				t.Errorf("versions: %+v", st)
			}
			if (st.Skew != "") != tc.skew {
				t.Errorf("skew %q, want one: %v", st.Skew, tc.skew)
			}
		})
	}
}

// R-API-17: an unreachable peer is still an error of GET /v1/sync/status (as before); the node's own facts are in GET /v1/status.
func TestSyncStatus_RAPI17_UnreachablePeerIsAnError(t *testing.T) {
	a, _, _ := twoNodes(t)
	a.PeerOverride.BaseURL = "https://127.0.0.1:1"
	if _, err := a.SyncStatus(context.Background()); err == nil {
		t.Fatal("an unreachable peer gave a status")
	}
}

// R-API-17: GET /v1/status carries `ha` on an HA node (role, VRRP state, the sync switch, the last results) and none on a node without HA.
func TestStatus_RAPI17_HABlock(t *testing.T) {
	ha, err := os.ReadFile("../../reference/examples/gateway-ha-shared-wan.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		ha     bool
		state  string
		off    bool
		failed bool
		held   string // the hold file's content (R-HA-59); "" none
	}{
		{name: "no HA"},
		{name: "master, sync on", ha: true, state: "MASTER\n"},
		{name: "backup, sync off, a failed push", ha: true, state: "backup\n", off: true, failed: true},
		{name: "no state yet", ha: true},
		{name: "held (R-HA-59)", ha: true, state: "FAULT\n", held: "1\n"},
		{name: "hold released", ha: true, state: "BACKUP\n", held: "0\n"},
		{name: "hold file damaged counts as held", ha: true, held: "yes\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, _ := newService(t)
			s.Root = t.TempDir()
			if tc.ha {
				if err := os.WriteFile(s.ConfigPath, ha, 0o640); err != nil {
					t.Fatal(err)
				}
			}
			if tc.state != "" {
				p := filepath.Join(s.Root, "run/dmz/ha.state")
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, []byte(tc.state), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.held != "" {
				p := filepath.Join(s.Root, "var/lib/dmz/ha/hold")
				_ = os.MkdirAll(filepath.Dir(p), 0o755)
				if err := os.WriteFile(p, []byte(tc.held), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			if tc.off {
				if err := SetSyncHold(s.Root, true, "A/B test", "joshua"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.failed {
				RecordSync(s.Root, "push", errors.New("the peer is unreachable: connection refused"))
			}
			w := httptest.NewRecorder()
			Handler(s).ServeHTTP(w, httptest.NewRequest("GET", "/v1/status", nil))
			var got struct {
				HA *HAStatusInfo `json:"ha"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
				t.Fatalf("%v: %s", err, w.Body)
			}
			if !tc.ha {
				if got.HA != nil {
					t.Errorf("a node without HA has an ha block: %+v", got.HA)
				}
				return
			}
			if got.HA == nil {
				t.Fatalf("no ha block: %s", w.Body)
			}
			wantState := map[string]string{"": "", "MASTER\n": "MASTER", "backup\n": "BACKUP", "FAULT\n": "FAULT", "BACKUP\n": "BACKUP"}[tc.state]
			if wantHeld := tc.held != "" && tc.held != "0\n"; got.HA.Hold.On != wantHeld || (wantHeld && got.HA.Hold.Since == nil) {
				t.Errorf("hold %+v, want on %v with a since", got.HA.Hold, wantHeld)
			}
			if got.HA.Role != "primary" || got.HA.State != wantState {
				t.Errorf("role %q state %q, want primary %q", got.HA.Role, got.HA.State, wantState)
			}
			if got.HA.Sync.Off != tc.off || (tc.off && got.HA.Sync.Reason != "A/B test") {
				t.Errorf("sync switch %+v, want off %v", got.HA.Sync, tc.off)
			}
			r, ok := got.HA.Last["push"]
			if ok != tc.failed || (tc.failed && (r.OK || r.Cause != "unreachable" || r.Error == "")) {
				t.Errorf("last push %+v (present %v), want a failure %v", r, ok, tc.failed)
			}
		})
	}
}
