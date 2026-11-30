// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
)

// R-HA-18, Q-HA-12: `dmzctl ha sync off` switches sync off with the reason and who; status and `ha status` say so; `on` switches it back; the last results are shown with their message.
func TestSyncCommands_QHA12(t *testing.T) {
	e := sharedEnv(t)
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "sync             on") {
		t.Fatalf("a fresh node: rc %d %s %s", rc, e.out, e.err)
	}
	if rc := e.ctl("sync", "off", "--reason", "A/B test of the new pools"); rc != 0 {
		t.Fatalf("off: rc %d %s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "sync is now OFF") {
		t.Fatalf("off said: %s", e.out)
	}
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "OFF:") || !strings.Contains(e.out.String(), "A/B test of the new pools") {
		t.Fatalf("status while off: rc %d %s", rc, e.out)
	}
	e.write("run/dmz/ha.state", "MASTER\n")
	if rc := e.ctl("status"); rc != 0 || !strings.Contains(e.out.String(), "sync             OFF:") {
		t.Fatalf("ha status while off: rc %d\n%s", rc, e.out)
	}
	if rc := e.ctl("sync", "on"); rc != 0 || !strings.Contains(e.out.String(), "sync is ON again") {
		t.Fatalf("on: rc %d %s", rc, e.out)
	}
	if h, _ := api.ReadSyncHold(e.root); h.Off {
		t.Fatal("still off")
	}
	api.RecordSync(e.root, "push", errString("the peer is unreachable: connection refused"))
	if rc := e.ctl("sync", "status"); rc != 0 || !strings.Contains(e.out.String(), "FAILED") || !strings.Contains(e.out.String(), "Nothing was sent") {
		t.Fatalf("status after a failed push: rc %d %s", rc, e.out)
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// peerAdmin is an admin section with a peer (admin.peer): what `dmzctl ha peer setup` writes.
const peerAdmin = `admin:
  enabled: true
  prefix: "fd5a:1c2d:3e4f::/64"
  peer:
    public_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
    endpoints: {lan: 10.20.0.3}
    api_cert_sha256: "0000000000000000000000000000000000000000000000000000000000000000"
`

// fakePush is the daemon's POST /v1/sync/push on a unix socket: it answers code and body and, like api.Service.Push, records the attempt (record nil: none).
type fakePush struct {
	code   int
	body   string
	record func(root string)
	got    []string // the request bodies
}

func (e *env) servePush(f *fakePush) {
	e.t.Helper()
	dir, err := os.MkdirTemp("", "dmzha")
	if err != nil {
		e.t.Fatal(err)
	}
	e.t.Cleanup(func() { _ = os.RemoveAll(dir) })
	e.socket = filepath.Join(dir, "dmzd.sock")
	ln, err := net.Listen("unix", e.socket)
	if err != nil {
		e.t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/v1/sync/push" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		f.got = append(f.got, string(b))
		if f.record != nil {
			f.record(e.root)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.code)
		_, _ = io.WriteString(w, f.body)
	})}
	go func() { _ = srv.Serve(ln) }()
	e.t.Cleanup(func() { _ = srv.Close() })
}

func recordPush(err error) func(string) {
	return func(root string) { api.RecordSync(root, "push", err) }
}

// R-CLI-87: `dmzctl ha sync push` asks this node's daemon (its root socket) to push, refuses what cannot work before it asks, warns on the standby, prints
// what was done or where it stopped with the cause and what to do, and exits non-zero on a failure.
func TestSyncPush_RCLI87(t *testing.T) {
	planned := `{"changed":true,"peer_plan":{"files":[{"path":"/etc/nftables.d/dmz.nft","action":"update"}],"services":[{"name":"nftables.service","action":"reload"}]},"zone_diff":[{"zone":"lan0","key":"dhcp","a":"x","b":"y"}]}`
	for _, tc := range []struct {
		name     string
		noPeer   bool   // no admin.peer in the document
		off      bool   // sync switched off on this node
		state    string // run/dmz/ha.state
		args     []string
		push     *fakePush // nil: no daemon answers
		rc       int
		out, err []string // each must be in stdout / stderr
		notOut   []string
		body     string // the request body the daemon got ("" no call)
	}{
		{name: "pushed", state: "MASTER", push: &fakePush{code: 200, body: planned, record: recordPush(nil)}, rc: 0, body: `{}`,
			out: []string{"pushed:", "update   /etc/nftables.d/dmz.nft", "reload   nftables.service", "zone lan0 dhcp differed"}, notOut: []string{"WARNING"}},
		{name: "the window goes along", state: "MASTER", args: []string{"--window", "12"}, push: &fakePush{code: 200, body: planned}, rc: 0, body: `{"window_minutes":12}`},
		{name: "already equal", state: "MASTER", push: &fakePush{code: 200, body: `{"changed":false,"peer_plan":null}`}, rc: 0, body: `{}`,
			out: []string{"nothing to push: the peer already has the same shared sections"}},
		{name: "planned, nothing to change", state: "MASTER", push: &fakePush{code: 200, body: `{"changed":false,"peer_plan":{"files":[]}}`}, rc: 0, body: `{}`,
			out: []string{"nothing on it would change"}},
		{name: "unreachable", state: "MASTER", rc: 1, body: `{}`,
			push: &fakePush{code: 502, body: `{"error":"This node could not send its shared configuration to the peer: the peer cannot be reached (x). Nothing was sent.","result":null}`,
				record: recordPush(errString("the peer is unreachable: dial tcp: connection refused"))},
			out: []string{"push FAILED before the plan", "cause    unreachable", "Nothing was sent."}},
		{name: "the peer's plan fails", state: "MASTER", rc: 1, body: `{}`,
			push: &fakePush{code: 502, body: `{"error":"This node could not ...: the peer refused or failed it","result":null}`,
				record: recordPush(errString("the peer's plan fails: vpn: bad key"))},
			out: []string{"push FAILED at step 1, the plan on the peer", "cause    refused"}},
		{name: "rolled back after the apply", state: "MASTER", rc: 1, body: `{}`,
			push: &fakePush{code: 502, body: `{"error":"This node could not ...; asked it to roll back","result":{"changed":true,"peer_plan":{"files":[]}}}`,
				record: recordPush(errString("the peer's API did not answer after the apply; asked it to roll back: timeout"))},
			out: []string{"push FAILED at step 3", "cause    rolled-back"}},
		{name: "version skew", state: "MASTER", rc: 1, body: `{}`,
			push: &fakePush{code: 502, body: `{"error":"pair protocol skew: this node 3, the peer 1","result":null}`, record: recordPush(errString("pair protocol skew: this node 3, the peer 1"))},
			out:  []string{"before the plan: the nodes' pair protocol versions are outside the window", "cause    version-skew"}},
		{name: "the standby warns and pushes", state: "BACKUP", push: &fakePush{code: 200, body: planned}, rc: 0, body: `{}`,
			out: []string{"pushed:"}, err: []string{"WARNING: this node is the standby", "correct the primary and run `dmzctl ha sync push` there"}},
		{name: "sync off refuses before asking", state: "MASTER", off: true, push: &fakePush{code: 200, body: planned}, rc: 1,
			err: []string{"nothing pushed: sync is switched off on this node", "the new pools", "dmzctl ha sync on"}},
		{name: "no peer refuses before asking", state: "MASTER", noPeer: true, push: &fakePush{code: 200, body: planned}, rc: 1,
			err: []string{"admin.peer is not configured", "dmzctl ha peer setup"}},
		{name: "a bad window", state: "MASTER", args: []string{"--window", "90"}, push: &fakePush{code: 200, body: planned}, rc: 1, err: []string{"--window must be 1 to 60"}},
		{name: "no daemon", state: "MASTER", rc: 1, err: []string{"the daemon is not running"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := sharedEnv(t)
			if !tc.noPeer {
				b, _ := os.ReadFile(e.cfg)
				e.write("gateway.yml", string(b)+peerAdmin)
			}
			e.write("run/dmz/ha.state", tc.state+"\n")
			if tc.off {
				if err := api.SetSyncHold(e.root, true, "A/B test of the new pools", "joshua"); err != nil {
					t.Fatal(err)
				}
			}
			if tc.push != nil {
				e.servePush(tc.push)
			} else {
				e.socket = filepath.Join(e.root, "none.sock")
			}
			rc := e.ctl(append([]string{"sync", "push"}, tc.args...)...)
			if rc != tc.rc {
				t.Fatalf("rc %d, want %d\nstdout: %s\nstderr: %s", rc, tc.rc, e.out, e.err)
			}
			for _, w := range tc.out {
				if !strings.Contains(e.out.String(), w) {
					t.Errorf("stdout lacks %q:\n%s", w, e.out)
				}
			}
			for _, w := range tc.notOut {
				if strings.Contains(e.out.String()+e.err.String(), w) {
					t.Errorf("output has %q:\n%s%s", w, e.out, e.err)
				}
			}
			for _, w := range tc.err {
				if !strings.Contains(e.err.String(), w) {
					t.Errorf("stderr lacks %q:\n%s", w, e.err)
				}
			}
			var got []string
			if tc.push != nil {
				got = tc.push.got
			}
			switch {
			case tc.body == "" && len(got) > 0:
				t.Errorf("the daemon was asked (%v), want no call", got)
			case tc.body != "" && (len(got) != 1 || got[0] != tc.body):
				t.Errorf("the daemon got %q, want one call with %s", got, tc.body)
			}
		})
	}
}
