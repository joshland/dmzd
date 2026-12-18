// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func mustDoc(t *testing.T, src string) any {
	t.Helper()
	doc, err := config.Parse([]byte(src))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	return doc
}

// R-AI-4: Needed finds every secret key of the examples, in table order.
func TestNeeded_RAI4_Examples(t *testing.T) {
	cases := []struct {
		file string
		want []string // keys
	}{
		{"../../examples/shared-ha/node-a-he.yml", []string{"ha.auth_pass_file", "ha.sync_key_file", "wan.ipv6.tunnel.update.password_file"}},
		{"../../examples/vip-ha/node-a.yml", []string{"ha.auth_pass_file", "ha.sync_key_file"}},
		{"../../examples/standalone/node.yml", nil},
	}
	for _, tc := range cases {
		t.Run(filepath.Base(tc.file), func(t *testing.T) {
			b, err := testutil.ReadExample(tc.file)
			if err != nil {
				t.Fatal(err)
			}
			doc := mustDoc(t, string(b))
			var got []string
			for _, r := range Needed(doc) {
				got = append(got, r.Key)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("keys = %v, want %v", got, tc.want)
			}
		})
	}
}

// R-AI-4: Needed walks lists (routing areas and their interfaces) and names the item index in the key.
func TestNeeded_RAI4_Lists(t *testing.T) {
	const doc = `
routing:
  ospf:
    enabled: true
    areas:
      - id: 0
        interfaces:
          - name: lan0
            auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf/lan0.key}
          - name: lan1
            auth: {type: md5, key_id: 2, key_file: ""}
          - name: lan2
            auth: {type: md5, key_id: 3, key_file: /etc/dmz/ospf/lan2.key}
      - id: 1
        interfaces:
          - name: wan0
            auth: {type: md5, key_id: 4, key_file: /etc/dmz/ospf/wan0.key}
`
	want := []Ref{
		{Key: "routing.ospf.areas[0].interfaces[0].auth.key_file", Path: "/etc/dmz/ospf/lan0.key"},
		{Key: "routing.ospf.areas[0].interfaces[2].auth.key_file", Path: "/etc/dmz/ospf/lan2.key"},
		{Key: "routing.ospf.areas[1].interfaces[0].auth.key_file", Path: "/etc/dmz/ospf/wan0.key"},
	}
	got := Needed(mustDoc(t, doc))
	if len(got) != len(want) {
		t.Fatalf("got %d refs, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i].Key != want[i].Key || got[i].Path != want[i].Path || got[i].Kind != "password" {
			t.Errorf("ref %d = %+v, want key %s path %s", i, got[i], want[i].Key, want[i].Path)
		}
	}
}

// R-AI-4: a missing key, a null, a non-string or a non-mapping parent is not a reference.
func TestNeeded_RAI4_NotReferences(t *testing.T) {
	cases := map[string]string{
		"empty":        ``,
		"no ha":        "lan: {}\n",
		"null path":    "ha:\n  auth_pass_file:\n",
		"number path":  "ha:\n  auth_pass_file: 42\n",
		"list not map": "ha:\n  - auth_pass_file: /etc/dmz/ha/vrrp.secret\n",
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			got := Needed(mustDoc(t, src))
			if len(got) != 0 {
				t.Fatalf("got %+v, want none", got)
			}
		})
	}
	if Needed(nil) != nil {
		t.Fatal("nil doc must give no refs")
	}
}

func TestKeyNames_RAI4(t *testing.T) {
	want := []string{"api_token_file", "auth_pass_file", "key", "key_file", "password_file", "psk_file", "secret_file", "sync_key_file"}
	if got := KeyNames(); !reflect.DeepEqual(got, want) {
		t.Fatalf("KeyNames = %v, want %v", got, want)
	}
}

// R-AI-4: Inspect reports status from metadata only; a symlink is not followed; a FIFO is not opened (that would block).
func TestInspect_RAI4(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, mode os.FileMode, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	okFile := write("ok", 0o600, "hunter2\n")
	wide := write("wide", 0o644, "x\n")
	group := write("group", 0o640, "x\n")
	empty := write("empty", 0o600, "")
	link := filepath.Join(dir, "link")
	if err := os.Symlink(okFile, link); err != nil {
		t.Fatal(err)
	}
	fifo := filepath.Join(dir, "fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, path string
		status     string
		mode       os.FileMode
	}{
		{"missing", filepath.Join(dir, "nope"), StatusMissing, 0},
		{"ok", okFile, StatusOK, 0o600},
		{"bad-mode 0644", wide, StatusBadMode, 0o644},
		{"bad-mode 0640", group, StatusBadMode, 0o640},
		{"empty", empty, StatusEmpty, 0o600},
		{"symlink", link, StatusSymlink, 0},
		{"fifo", fifo, StatusNotFile, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := Inspect(tc.path)
			if st.Status != tc.status {
				t.Fatalf("status = %s, want %s", st.Status, tc.status)
			}
			if tc.mode != 0 && st.Mode != tc.mode {
				t.Errorf("mode = %o, want %o", st.Mode, tc.mode)
			}
			if st.OK() != (tc.status == StatusOK) {
				t.Errorf("OK() = %v for %s", st.OK(), tc.status)
			}
		})
	}
	if st := Inspect(okFile); st.Size != int64(len("hunter2\n")) || st.Owner == "" {
		t.Errorf("size/owner = %d %q", st.Size, st.Owner)
	}
	if st := Inspect(link); st.Size == int64(len("hunter2\n")) {
		t.Errorf("symlink state followed the link: %+v", st)
	}
}

// R-AI-4: the table is consistent: every pattern has a purpose, a default path and a known kind.
func TestTable_RAI4(t *testing.T) {
	kinds := map[string]bool{"hex": true, "wg": true, "token": true, "password": true}
	for _, e := range Table {
		if e.Pattern == "" || e.Purpose == "" || !strings.HasPrefix(e.Default, "/") || !kinds[e.Kind] {
			t.Errorf("bad entry %+v", e)
		}
	}
}

// R-SEC-41. TestConfine_RSEC41: the directory of each kind, and what is refused.
func TestConfine_RSEC41(t *testing.T) {
	tests := []struct {
		key, path string
		bad       string // a substring of the reason; "" is accepted
	}{
		{KeyHAAuth, "/etc/dmz/ha/vrrp.secret", ""},
		{KeyHAAuth, "/etc/dmz/ha/other", ""},
		{KeyHASync, "/etc/dmz/ha/sync.key", ""},
		{KeyHE, "/etc/dmz/he/update.secret", ""},
		{KeyPeer, "/etc/dmz/peer/api.token", ""},
		{KeyOSPFAuth, "/etc/dmz/ospf/lan0.key", ""},
		{KeyHAAuth, "/etc/dmz/ha.secret", "directly in /etc/dmz/ha/"},
		{KeyHAAuth, "/etc/dmz/ha/sub/x", "directly in /etc/dmz/ha/"},
		{KeyHAAuth, "/etc/dmz/ha/", "cleaned"},
		{KeyHAAuth, "/etc/dmz/ha/../he/update.secret", "cleaned"},
		{KeyHAAuth, "/etc/dmz//ha/x", "cleaned"},
		{KeyHAAuth, "/etc/dmz/ha", "directly in"},
		{KeyHAAuth, "/", "directly in"},
		{KeyHAAuth, "ha/vrrp.secret", "directly in"},
		{KeyHAAuth, "", "directly in"},
		{KeyHAAuth, "/etc/dmz/ha/sync.key", "file of ha.sync_key_file"},
		{KeyHASync, "/etc/dmz/ha/vrrp.secret", "file of ha.auth_pass_file"},
		{KeyHE, "/etc/dmz/peer/api.token", "directly in /etc/dmz/he/"},
		{KeyPeer, "/etc/dmz/he/update.secret", "directly in /etc/dmz/peer/"},
		{KeyOSPFAuth, "/etc/dmz/wg/wgr0/private.key", "directly in /etc/dmz/ospf/"},
		// R-SEC-57: the path is written into other programs' files
		{KeyPeer, "/etc/dmz/peer/fw-b.example.net_1+2.token", ""},
		{KeyHE, "/etc/dmz/he/a b", "plain file name"},
		{KeyHE, "/etc/dmz/he/a\nb", "plain file name"},
		{KeyOSPFAuth, "/etc/dmz/ospf/a\"b", "plain file name"},
		{KeyIPsecPSK, "/etc/dmz/ipsec/a@b", "plain file name"},
		{KeyHE, "/etc/dmz/he/a%b", "plain file name"},
		{KeyHE, "/etc/dmz/he/.hidden", "plain file name"},
	}
	for _, tc := range tests {
		got := Confine(tc.key, tc.path)
		if tc.bad == "" && got != "" || !strings.Contains(got, tc.bad) {
			t.Errorf("Confine(%s, %q) = %q, want %q", tc.key, tc.path, got, tc.bad)
		}
	}
	for _, e := range Table { // every key of the table is confined
		if _, ok := confined[e.Pattern]; !ok {
			t.Errorf("%s has no directory", e.Pattern)
		}
		if why := Confine(e.Pattern, e.Default); why != "" {
			t.Errorf("the default of %s is refused: %s", e.Pattern, why)
		}
	}
}

// R-SEC-41. TestLegacy_RSEC41: the old flat names map to the new paths, nothing else does.
func TestLegacy_RSEC41(t *testing.T) {
	for _, tc := range []struct{ key, path, want string }{
		{KeyHAAuth, "/etc/dmz/ha.secret", "/etc/dmz/ha/vrrp.secret"},
		{KeyHASync, "/etc/dmz/ha-sync.key", "/etc/dmz/ha/sync.key"},
		{KeyHE, "/etc/dmz/he.secret", "/etc/dmz/he/update.secret"},
		{KeyPeer, "/etc/dmz/admin/peer.token", "/etc/dmz/peer/api.token"},
		{KeyOSPFAuth, "/etc/dmz/ospf.lan0.key", "/etc/dmz/ospf/lan0.key"},
		{KeyOSPFAuth, "/etc/dmz/ospf.a/b.key", ""},
		{KeyHAAuth, "/etc/dmz/ha-sync.key", ""},
		{KeyHAAuth, "/etc/dmz/ha/vrrp.secret", ""},
	} {
		got, ok := Legacy(tc.key, tc.path)
		if got != tc.want || ok != (tc.want != "") {
			t.Errorf("Legacy(%s, %q) = %q, %v", tc.key, tc.path, got, ok)
		}
	}
}

// R-SEC-47 (report-77): the peer's API token is the only per-node key of the table; every other key, and any key added later, is common.
func TestPerNode_RSEC47_OnlyThePeerTokenIsPerNode(t *testing.T) {
	for _, e := range Table {
		if got, want := PerNode(e.Pattern), e.Pattern == KeyPeer; got != want {
			t.Errorf("PerNode(%s) = %v, want %v", e.Pattern, got, want)
		}
	}
	if PerNode("some.future_file") {
		t.Error("a key not listed is per node; the default is common")
	}
}
