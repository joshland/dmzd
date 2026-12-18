// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// TestProtectedChanges_RSEC39 is the table of what counts as a protected key and as a change to one.
func TestProtectedChanges_RSEC39(t *testing.T) {
	base := "admin:\n  peer: {public_key: AAA, endpoints: {mgmt: 10.0.0.2}, api_token_file: /etc/dmz/peer/api.token}\nha: {peer: 10.1.1.2, peer_key: K1, auth_pass_file: /etc/dmz/ha/vrrp.secret, vrid: 10}\n" +
		"wan:\n  ipv6:\n    tunnel:\n      update: {url: https://a.example/update, username: u, password_file: /etc/dmz/he/update.secret}\n"
	tests := []struct {
		name, old, new string
		want           []string
	}{
		{"same", base, base, nil},
		{"unprotected key", base, strings.Replace(base, "vrid: 10", "vrid: 11", 1), nil},
		{"peer token file", base, strings.Replace(base, "peer/api.token", "wg/x/private.key", 1), []string{"admin.peer.api_token_file"}},
		{"peer endpoint", base, strings.Replace(base, "10.0.0.2", "198.51.100.9", 1), []string{"admin.peer.endpoints.mgmt"}},
		{"peer public key", base, strings.Replace(base, "AAA", "BBB", 1), []string{"admin.peer.public_key"}},
		{"ha peer and key", base, strings.Replace(strings.Replace(base, "10.1.1.2", "10.1.1.9", 1), "K1", "K2", 1), []string{"ha.peer", "ha.peer_key"}},
		{"broker url", base, strings.Replace(base, "a.example", "evil.example", 1), []string{"wan.ipv6.tunnel.update.url"}},
		{"broker password file", base, strings.Replace(base, "he/update.secret", "ha/vrrp.secret", 1), []string{"wan.ipv6.tunnel.update.password_file"}},
		{"auth_pass_file", base, strings.Replace(base, "ha/vrrp.secret", "other", 1), []string{"ha.auth_pass_file"}},
		{"admin.peer removed", base, "ha: {vrid: 10, peer: 10.1.1.2, peer_key: K1, auth_pass_file: /etc/dmz/ha/vrrp.secret}\nwan: {ipv6: {tunnel: {update: {url: https://a.example/update, username: u, password_file: /etc/dmz/he/update.secret}}}}\n",
			[]string{"admin.peer.api_token_file", "admin.peer.endpoints.mgmt", "admin.peer.public_key"}},
		{"nothing before", "", "ha: {auth_pass_file: /x}\nbird: {config_file: /y}\n", []string{"bird.config_file", "ha.auth_pass_file"}},
		{"a list item", "routing: {ospf: {areas: [{interfaces: [{auth: {key_file: /a}}]}]}}\n", "routing: {ospf: {areas: [{interfaces: [{auth: {key_file: /b}}]}]}}\n",
			[]string{"routing.ospf.areas[0].interfaces[0].auth.key_file"}},
		// where a stored credential is sent: a dynamic DNS entry keeps its secret_file, the log shipper its credentials_file
		{"dynamic DNS server", "ddns: [{provider: custom, name: a.example.net, secret_file: /s, options: {url: https://a.example/}}]\n", "ddns: [{provider: custom, name: a.example.net, secret_file: /s, options: {url: https://b.example/}}]\n",
			[]string{"ddns[0].options.url"}},
		{"dynamic DNS provider, the mapping form", "ddns: {enabled: true, names: [{provider: cloudflare, name: a.example.net, secret_file: /s}]}\n", "ddns: {enabled: true, names: [{provider: custom, name: a.example.net, secret_file: /s, options: {url: https://b.example/}}]}\n",
			[]string{"ddns.names[0].options.url", "ddns.names[0].provider"}},
		{"dynamic DNS name, ttl and switch stay with apply", "ddns: {enabled: true, names: [{provider: cloudflare, name: a.example.net, ttl: 300, secret_file: /s}]}\n", "ddns: {enabled: false, names: [{provider: cloudflare, name: b.example.net, ttl: 600, secret_file: /s}]}\n", nil},
		{"log server", "logging: {ship: {loki: {url: https://a.example, credentials_file: /c}}}\n", "logging: {ship: {loki: {url: https://b.example, credentials_file: /c}}}\n", []string{"logging.ship.loki.url"}},
		{"kernel settings that override the renderer (R-SEC-60)", "sysctl: {dangerous: {vm.swappiness: 10}}\n", "sysctl: {dangerous: {vm.swappiness: 20}}\n", []string{"sysctl.dangerous.vm.swappiness"}},
		{"IPsec peer and remote id (A17-N5)", "ipsec: {tunnels: [{name: hq, peer: 198.51.100.1, remote_id: hq.example.net, ike: default}]}\n", "ipsec: {tunnels: [{name: hq, peer: 198.51.100.9, remote_id: x.example.net, ike: x}]}\n",
			[]string{"ipsec.tunnels[0].peer", "ipsec.tunnels[0].remote_id"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ProtectedChanges([]byte(tc.old), []byte(tc.new))
			if err != nil {
				t.Fatal(err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// TestApplyScope_RSEC39 : an apply of a document that changes a protected key is refused below admin, naming the keys, and passes at admin and on the root socket.
func TestApplyScope_RSEC39(t *testing.T) {
	doc, err := os.ReadFile("../../reference/examples/gateway-6in4.yml")
	if err != nil {
		t.Fatal(err)
	}
	body := func() string { b, _ := json.Marshal(map[string]any{"document": string(doc)}); return string(b) }()
	tests := []struct {
		scope     string // "" = the unix socket without the header (root)
		wantCode  int
		wantNamed bool
	}{{"read", 403, true}, {"apply", 403, true}, {"peer", 403, true}, {"admin", 0, false}, {"", 0, false}}
	for _, tc := range tests {
		t.Run("scope "+tc.scope, func(t *testing.T) {
			s, _ := newService(t)
			h := TrustScopeHeader(Handler(s))
			req := httptest.NewRequest("POST", "/v1/apply", strings.NewReader(body))
			if tc.scope != "" {
				req.Header.Set(ScopeHeader, tc.scope)
			}
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if tc.wantCode != 0 && rec.Code != tc.wantCode || tc.wantCode == 0 && rec.Code == http.StatusForbidden {
				t.Fatalf("code %d: %s", rec.Code, rec.Body)
			}
			if tc.wantNamed && !strings.Contains(rec.Body.String(), "wan.ipv6.tunnel.update.password_file") {
				t.Errorf("the refusal does not name the keys: %s", rec.Body)
			}
		})
	}
}

// TestApplyScope_RSEC39_UnchangedKeysNeedNoAdmin: an apply that leaves the protected keys as they are (here, the document on disk) is for the apply scope.
func TestApplyScope_RSEC39_UnchangedKeysNeedNoAdmin(t *testing.T) {
	s, cfg := newService(t)
	b, _ := os.ReadFile(cfg)
	if err := s.checkProtected("apply", b); err != nil {
		t.Errorf("an unchanged document was refused: %v", err)
	}
}

// TestScopeHeader_RSEC39: only the unix-socket wrapper reads the scope header; the network chain takes the token's scope, whatever the client sends.
func TestScopeHeader_RSEC39(t *testing.T) {
	seen := ""
	probe := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = ScopeOf(r.Context()) })
	for _, tc := range []struct{ header, want string }{{"", "admin"}, {"apply", "apply"}, {"peer", "peer"}, {"nonsense", "read"}} {
		r := httptest.NewRequest("GET", "/", nil)
		if tc.header != "" {
			r.Header.Set(ScopeHeader, tc.header)
		}
		TrustScopeHeader(probe).ServeHTTP(httptest.NewRecorder(), r)
		if seen != tc.want {
			t.Errorf("header %q: scope %q, want %q", tc.header, seen, tc.want)
		}
	}
	// the network side: the token decides
	h, tk, _ := authChain(t)
	sec, _, _ := tk.Create("a", "apply")
	req := httptest.NewRequest("GET", "/v1/keys/tunnels", nil)
	req.Header.Set("Authorization", "Bearer "+sec)
	req.Header.Set(ScopeHeader, "admin")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Errorf("an apply token with a forged scope header got %d", rec.Code)
	}
}

// TestPeerScope_RSEC40: the peer scope does what apply does, plus the key export; apply does not reach the key export; admin does.
func TestPeerScope_RSEC40(t *testing.T) {
	for _, c := range []struct {
		have, method, path string
		want               bool
	}{
		{"peer", "POST", "/v1/sync/apply", true}, {"peer", "GET", "/v1/status", true}, {"peer", "POST", "/v1/dns/events", true},
		{"peer", "GET", "/v1/keys/tunnels", true}, {"peer", "POST", "/v1/keys/sync", true}, {"peer", "GET", "/v1/tokens", false},
		{"apply", "GET", "/v1/keys/tunnels", false}, {"apply", "POST", "/v1/keys/sync", false}, {"plan", "GET", "/v1/keys/tunnels", false},
		{"events", "GET", "/v1/keys/tunnels", false}, {"admin", "GET", "/v1/keys/tunnels", true}, {"admin", "POST", "/v1/keys/sync", true},
	} {
		if got := ScopeAllows(c.have, NeedScope(c.method, c.path)); got != c.want {
			t.Errorf("%s %s %s: %v, want %v", c.have, c.method, c.path, got, c.want)
		}
	}
	tk := &Tokens{Path: filepath.Join(t.TempDir(), "t.json")}
	if _, _, err := tk.Create("p", "peer"); err != nil {
		t.Errorf("a peer token cannot be made: %v", err)
	}
}
