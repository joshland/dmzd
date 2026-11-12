// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"crypto/tls"
	"io/fs"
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

// TestAudit_RSEC37_EveryRouteIsAudited walks every route the API registers: each one writes an audit line (with the actor, the source and the level), except the few
// read-only calls named in unaudited, which still write one when they are refused. A new route needs no entry.
func TestAudit_RSEC37_EveryRouteIsAudited(t *testing.T) {
	s, _ := newService(t)
	routes := Routes(s)
	if len(routes) < 20 {
		t.Fatalf("only %d routes found", len(routes))
	}
	for _, pat := range routes {
		method, path, _ := strings.Cut(pat, " ")
		path = strings.TrimSuffix(path, "{$}")
		if strings.HasSuffix(path, "/") && path != "/" {
			path += "x" // a subtree pattern
		}
		for _, refuse := range []bool{false, true} {
			a := &Audit{Path: filepath.Join(t.TempDir(), "audit.log")}
			code := 200
			if refuse {
				code = 401
			}
			h := a.Middleware("root", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
			req := httptest.NewRequest(method, path, strings.NewReader(""))
			req.RemoteAddr = "192.0.2.7:4242"
			h.ServeHTTP(httptest.NewRecorder(), req)
			b, _ := os.ReadFile(a.Path)
			exempt := isUnaudited(method, path)
			if exempt && !refuse {
				if len(b) != 0 {
					t.Errorf("%s: exempt route was audited", pat)
				}
				if method != "GET" {
					t.Errorf("%s: only GET may be exempt", pat)
				}
				continue
			}
			line := string(b)
			for _, want := range []string{`"path":"` + path + `"`, `"method":"` + method + `"`, `"actor":"root"`, `"source":"192.0.2.7:4242"`, `"level":`} {
				if !strings.Contains(line, want) {
					t.Errorf("%s (refused %v): audit line lacks %s: %q", pat, refuse, want, line)
				}
			}
			if refuse && !strings.Contains(line, `"level":"warn"`) && !strings.Contains(line, `"level":"alert"`) {
				t.Errorf("%s: a refusal must be at level warn or alert: %q", pat, line)
			}
		}
	}
	// the key-export routes are at level alert, and a failed authentication names its source
	a := &Audit{Path: filepath.Join(t.TempDir(), "audit.log")}
	h := a.Middleware("root", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "/v1/keys/tunnels", nil))
	if b, _ := os.ReadFile(a.Path); !strings.Contains(string(b), `"level":"alert"`) {
		t.Errorf("key export: %s", b)
	}
}

// TestUI_RAPI7_NoMarkupFromDataAndNoInlineCode: the UI files hold no innerHTML, no inline script, style or handler, the page links its script and style as files,
// and the CSP names 'self' only (S-12).
func TestUI_RAPI7_NoMarkupFromDataAndNoInlineCode(t *testing.T) {
	files := map[string][]byte{}
	for _, n := range []string{"index.html", "app.js", "style.css"} {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = b
	}
	for n, b := range files {
		for _, bad := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
			if bytes.Contains(b, []byte(bad)) {
				t.Errorf("%s uses %s", n, bad)
			}
		}
	}
	page := string(files["index.html"])
	for _, bad := range []string{"<style", " style=", "onclick=", "onchange=", "onload="} {
		if strings.Contains(page, bad) {
			t.Errorf("index.html has inline code: %s", bad)
		}
	}
	if strings.Count(page, "<script") != 1 || !strings.Contains(page, `<script src="app.js">`) || !strings.Contains(page, `href="style.css"`) {
		t.Errorf("the page must link app.js and style.css and carry no other script")
	}
	h, _, _ := authChain(t)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/", nil))
	csp := rec.Header().Get("Content-Security-Policy")
	if strings.Contains(csp, "unsafe-inline") || !strings.Contains(csp, "script-src 'self'") || !strings.Contains(csp, "style-src 'self'") {
		t.Errorf("CSP: %q", csp)
	}
	for _, p := range []string{"/ui/app.js", "/ui/style.css"} {
		r := httptest.NewRecorder()
		h.ServeHTTP(r, httptest.NewRequest("GET", p, nil))
		if r.Code != 200 {
			t.Errorf("%s: %d", p, r.Code)
		}
	}
}
