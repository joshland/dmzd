// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func authChain(t *testing.T) (http.Handler, *Tokens, string) {
	t.Helper()
	s, _ := newService(t)
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	audit := &Audit{Path: filepath.Join(dir, "audit.log")}
	return audit.Middleware("", RequireToken(tk, Handler(s))), tk, audit.Path
}

func doReq(h http.Handler, method, path, token, body string) int {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec.Code
}

func TestTokenScopes(t *testing.T) {
	h, tk, _ := authChain(t)
	secrets := map[string]string{}
	for _, sc := range Scopes {
		s, _, err := tk.Create("t-"+sc, sc)
		if err != nil {
			t.Fatal(err)
		}
		secrets[sc] = s
	}
	if code := doReq(h, "GET", "/v1/version", "", ""); code != 401 {
		t.Errorf("no token: %d", code)
	}
	if code := doReq(h, "GET", "/v1/version", "dmzt_nope", ""); code != 401 {
		t.Errorf("unknown token: %d", code)
	}
	for _, tc := range []struct {
		scope, method, path string
		ok                  bool
	}{
		{"read", "GET", "/v1/version", true},
		{"read", "POST", "/v1/plan", false},
		{"plan", "POST", "/v1/validate", true},
		{"plan", "POST", "/v1/apply", false},
		{"plan", "GET", "/v1/status", true},
		{"apply", "POST", "/v1/rollback", true},
		{"apply", "GET", "/v1/tokens", false},
		{"admin", "POST", "/v1/rollback", true},
	} {
		code := doReq(h, tc.method, tc.path, secrets[tc.scope], "")
		if tc.ok && (code == 401 || code == 403) || !tc.ok && code != 403 {
			t.Errorf("%s token on %s %s: %d (want allowed=%v)", tc.scope, tc.method, tc.path, code, tc.ok)
		}
	}
}

func TestTokenFileHoldsOnlyHashes(t *testing.T) {
	_, tk, _ := authChain(t)
	secret, tok, err := tk.Create("ci", "plan")
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(tk.Path)
	if strings.Contains(string(b), secret) {
		t.Error("the secret is in the token file")
	}
	if fi, _ := os.Stat(tk.Path); fi.Mode().Perm() != 0o600 {
		t.Errorf("token file mode %o", fi.Mode().Perm())
	}
	if _, ok := tk.Lookup(secret); !ok {
		t.Error("lookup of a fresh token fails")
	}
	if err := tk.Revoke(tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := tk.Lookup(secret); ok {
		t.Error("a revoked token still works")
	}
	if _, _, err := tk.Create("x", "root"); err == nil {
		t.Error("an unknown scope was accepted")
	}
}

func TestAuditLine(t *testing.T) {
	h, tk, auditPath := authChain(t)
	secret, _, _ := tk.Create("ci", "apply")
	doReq(h, "POST", "/v1/plan", secret, "")
	doReq(h, "GET", "/v1/version", secret, "")
	doReq(h, "POST", "/v1/apply", "dmzt_bad", "{}")
	b, _ := os.ReadFile(auditPath)
	lines := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"actor":"token:ci(`) || !strings.Contains(lines[0], `"path":"/v1/plan"`) || !strings.Contains(lines[0], `"body_sha256"`) {
		t.Fatalf("audit: %q", lines)
	}
	if !strings.Contains(lines[1], `"actor":"unknown token"`) || !strings.Contains(lines[1], `"status":401`) {
		t.Errorf("a refused call must be audited: %q", lines[1])
	}
}

func TestCheckListenAddr(t *testing.T) {
	for addr, ok := range map[string]bool{"192.168.1.1:8443": true, "[fd5a::1]:8443": true, "0.0.0.0:8443": false, "[::]:8443": false, "example.org:8443": false, "8443": false} {
		if _, err := CheckListenAddr(addr); (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", addr, err, ok)
		}
	}
}

func TestTLSListenerRoundTrip(t *testing.T) {
	s, _ := newService(t)
	dir := t.TempDir()
	cert, err := EnsureCert(filepath.Join(dir, "c.crt"), filepath.Join(dir, "c.key"), net.ParseIP("127.0.0.1"))
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "c.key")); fi.Mode().Perm() != 0o600 {
		t.Errorf("key mode %o", fi.Mode().Perm())
	}
	tk := &Tokens{Path: filepath.Join(dir, "t.json")}
	secret, _, _ := tk.Create("ci", "read")
	srv := NetworkServer("127.0.0.1:0", cert, tk, &Audit{Path: filepath.Join(dir, "a.log")}, Handler(s))
	ts := httptest.NewUnstartedServer(srv.Handler)
	ts.TLS = srv.TLSConfig
	ts.StartTLS()
	defer ts.Close()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} //nolint:gosec // a self-signed test certificate
	req, _ := http.NewRequest("GET", ts.URL+"/v1/version", nil)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := cl.Do(req)
	if err != nil || resp.StatusCode != 200 {
		t.Fatalf("round trip: %v %v", resp, err)
	}
	resp.Body.Close()
}

func TestUIIsServedWithoutATokenButTheAPIIsNot(t *testing.T) {
	h, _, _ := authChain(t)
	for _, path := range []string{"/ui/"} {
		req := httptest.NewRequest("GET", path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<title>dmzd</title>") {
			t.Errorf("%s: %d", path, rec.Code)
		}
		if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "frame-ancestors 'none'") {
			t.Errorf("%s: no CSP: %q", path, csp)
		}
	}
	if code := doReq(h, "GET", "/", "", ""); code != 302 {
		t.Errorf("/ should redirect to the UI: %d", code)
	}
	if code := doReq(h, "GET", "/v1/status", "", ""); code != 401 {
		t.Errorf("the API behind the page still needs a token: %d", code)
	}
}
