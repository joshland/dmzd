// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeNICRoot is a /sys/class/net with the given physical interfaces: name -> {mac, carrier}.
func fakeNICRoot(t *testing.T, nics map[string][2]string) string {
	t.Helper()
	root := t.TempDir()
	for name, v := range nics {
		d := filepath.Join(root, name)
		for _, f := range []struct{ p, c string }{{"address", v[0]}, {"carrier", v[1]}, {"operstate", map[string]string{"1": "up", "0": "down"}[v[1]]}} {
			if err := os.MkdirAll(filepath.Dir(filepath.Join(d, f.p)), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(d, f.p), []byte(f.c+"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Join(d, "device"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

type nicsReplyForTest struct {
	Self struct {
		Name string
		NICs []struct {
			Name    string
			MAC     string
			Carrier bool
			State   string
			IPv4    []string
		}
	}
	Peer *struct {
		Name string
		NICs []struct {
			Name    string
			MAC     string
			Carrier bool
		}
	}
}

// R-WEB-30: the import page can ask this machine for its interfaces and MACs (what a backup does not have), behind the login, and the answer holds nothing but
// what the kernel shows: names, MACs, link, IPv4 addresses.
func TestImportNICs_RWEB30_ListsThisMachine(t *testing.T) {
	old := importNICRoot
	importNICRoot = fakeNICRoot(t, map[string][2]string{"ens18": {"BC:24:11:8E:AE:6E", "1"}, "ens19": {"bc:24:11:00:39:a8", "0"}})
	defer func() { importNICRoot = old }()
	f := newFlow(t, 3)
	if rec := f.do(http.MethodGet, "/import/nics", nil, nil); rec.Code != http.StatusSeeOther {
		t.Errorf("without a session = %d, want a redirect to /login", rec.Code)
	}
	f.login("testcode")
	rec := f.do(http.MethodGet, "/import/nics", nil, nil)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("%d %q", rec.Code, rec.Header().Get("Content-Type"))
	}
	var r nicsReplyForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Self.Name == "" || len(r.Self.NICs) != 2 || r.Peer != nil {
		t.Fatalf("reply %+v", r)
	}
	if n := r.Self.NICs[0]; n.Name != "ens18" || n.MAC != "bc:24:11:8e:ae:6e" || !n.Carrier || n.State != "up" {
		t.Errorf("first NIC %+v (the MAC is lower case, the list sorted by name)", n)
	}
	if n := r.Self.NICs[1]; n.Name != "ens19" || n.Carrier || n.State != "down" {
		t.Errorf("second NIC %+v", n)
	}
}

// R-WEB-30: with a peer paired, its interfaces are in the answer too.
func TestImportNICs_RWEB30_IncludesThePairedPeer(t *testing.T) {
	old := importNICRoot
	importNICRoot = fakeNICRoot(t, map[string][2]string{"ens18": {"bc:24:11:00:00:01", "1"}})
	defer func() { importNICRoot = old }()
	a := startPairNode(t, "fw1", "aaaa2222")
	b := startPairNode(t, "fw2", "bbbb3333")
	if _, err := a.s.Pairing().Connect(t.Context(), b.addr, "bbbb3333"); err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: a.s, h: a.s.routes(), out: a.out}
	f.login("logincode")
	var r nicsReplyForTest
	rec := f.do(http.MethodGet, "/import/nics", nil, nil)
	if err := json.Unmarshal(rec.Body.Bytes(), &r); err != nil {
		t.Fatal(err)
	}
	if r.Peer == nil || r.Peer.Name != "fw2" {
		t.Fatalf("peer = %+v", r.Peer)
	}
}

// R-WEB-30, R-WEB-70 (issue dmzd#11): on the workstation the import lists none of this machine's NICs, which are not the device's, and says why; the edit
// page's MAC hint names none either. On the device both still list them.
func TestImportNICs_RWEB30_WorkstationListsNone(t *testing.T) {
	old := importNICRoot
	importNICRoot = fakeNICRoot(t, map[string][2]string{"wlp2s0": {"aa:bb:cc:00:00:01", "1"}})
	defer func() { importNICRoot = old }()
	for _, ws := range []bool{false, true} {
		f := newFlow(t, 3)
		f.s.opt.Workstation = ws
		f.login("testcode")
		var r struct {
			Self        struct{ NICs []json.RawMessage }
			Workstation bool
		}
		if err := json.Unmarshal(f.do(http.MethodGet, "/import/nics", nil, nil).Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{false: 1, true: 0}[ws]; len(r.Self.NICs) != want || r.Workstation != ws {
			t.Errorf("workstation %v: %d NICs, flag %v; want %d, %v", ws, len(r.Self.NICs), r.Workstation, want, ws)
		}
		d := editData{YAML: "wan: {match: {mac: FILL-IN-MAC-OF-ha0}}\n"}
		editHints(&d, ws)
		all := strings.Join(d.Hints, "\n")
		if strings.Contains(all, "aa:bb:cc:00:00:01") == ws || strings.Contains(all, "is open") {
			t.Errorf("workstation %v: hints %q", ws, all)
		}
	}
}
