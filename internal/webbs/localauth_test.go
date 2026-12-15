// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"testing"
)

// TestLocalAuth_RWEB74_PeerUIDReadsTheClientRow: the owner is read from the row whose local end is the peer and whose remote end is the
// server, never from the server's own accepted socket (the same ports swapped).
func TestLocalAuth_RWEB74_PeerUIDReadsTheClientRow(t *testing.T) {
	peer, local := netip.MustParseAddrPort("127.0.0.1:40000"), netip.MustParseAddrPort("127.0.0.1:8444")
	p, l := procAddr(peer, false), procAddr(local, false)
	if want := "0100007F:9C40"; p != want && p != "7F000001:9C40" {
		t.Fatalf("procAddr = %s, want %s on little-endian", p, want)
	}
	tcp := "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n" +
		"   0: " + l + " 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1\n" + // the listener
		"   1: " + l + " " + p + " 01 00000000:00000000 00:00000000 00000000  1000        0 2 1\n" + // the server's accepted end
		"   2: " + p + " " + l + " 01 00000000:00000000 00:00000000 00000000  1001        0 3 1\n" // the client's end
	read := func(f string) ([]byte, error) {
		if f == "/proc/net/tcp" {
			return []byte(tcp), nil
		}
		return nil, errors.New("absent")
	}
	if uid, ok := peerUID(read, peer, local); !ok || uid != 1001 {
		t.Errorf("peerUID = %d %v, want the client's 1001", uid, ok)
	}
	if _, ok := peerUID(read, netip.MustParseAddrPort("127.0.0.1:40001"), local); ok {
		t.Error("a peer with no row was given an owner")
	}
	if _, ok := peerUID(func(string) ([]byte, error) { return nil, errors.New("no /proc") }, peer, local); ok {
		t.Error("without /proc an owner was found")
	}
	if got := procAddr(netip.MustParseAddrPort("[::1]:8444"), true); got != "00000000000000000000000001000000:20FC" && got != "00000000000000000000000000000001:20FC" {
		t.Errorf("procAddr ::1 = %s", got)
	}
}

// TestLocalAuth_RWEB74_OwnAccountNeedsNoCode: on a workstation with a loopback listener the admin's own account opens the page without the
// code; another account, a foreign host name, a node's webbs and a network listener still get the login page (R-WEB-2).
func TestLocalAuth_RWEB74_OwnAccountNeedsNoCode(t *testing.T) {
	other := func(netip.AddrPort, netip.AddrPort) (int, bool) { return os.Getuid() + 1, true }
	unknown := func(netip.AddrPort, netip.AddrPort) (int, bool) { return 0, false }
	for name, tc := range map[string]struct {
		opt    Options
		uid    func(netip.AddrPort, netip.AddrPort) (int, bool)
		host   string
		noCode bool
	}{
		"own account, real /proc":  {opt: Options{Listen: "127.0.0.1:8444", Workstation: true}, noCode: true},
		"localhost host name":      {opt: Options{Listen: "127.0.0.1:8444", Workstation: true}, host: "localhost:8444", noCode: true},
		"another account":          {opt: Options{Listen: "127.0.0.1:8444", Workstation: true}, uid: other},
		"owner unknown":            {opt: Options{Listen: "127.0.0.1:8444", Workstation: true}, uid: unknown},
		"rebound outside name":     {opt: Options{Listen: "127.0.0.1:8444", Workstation: true}, host: "evil.example:8444"},
		"a node's webbs":           {opt: Options{Listen: "127.0.0.1:8444"}},
		"workstation on a network": {opt: Options{Listen: "192.0.2.1:8444", Network: true, Workstation: true}},
	} {
		t.Run(name, func(t *testing.T) {
			tc.opt.OutDir, tc.opt.StateDir, tc.opt.Code = t.TempDir(), t.TempDir(), "testcode"
			s, err := New(tc.opt)
			if err != nil {
				t.Fatal(err)
			}
			s.peerUID = tc.uid
			srv := httptest.NewTLSServer(s.routes())
			defer srv.Close()
			cl := srv.Client()
			cl.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
			for _, path := range []string{"/", "/login"} {
				req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
				if tc.host != "" {
					req.Host = tc.host
				}
				resp, err := cl.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				_ = resp.Body.Close()
				toLogin := resp.StatusCode == http.StatusSeeOther && resp.Header.Get("Location") == "/login"
				loginPage := path == "/login" && resp.StatusCode == http.StatusOK
				if asked := toLogin || loginPage; asked == tc.noCode {
					t.Errorf("%s: %d %s, code asked %v, want %v", path, resp.StatusCode, resp.Header.Get("Location"), asked, !tc.noCode)
				}
			}
			if got := s.CodeFree(); got != (tc.opt.Workstation && tc.opt.Listen == "127.0.0.1:8444") {
				t.Errorf("CodeFree = %v", got)
			}
		})
	}
}
