// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

const secretCfg = "ha:\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\nwan:\n  ipv6:\n    tunnel:\n      update:\n        password_file: /etc/dmz/he/update.secret\n" +
	"routing:\n  ospf:\n    areas:\n      - interfaces:\n          - auth: {key_file: /etc/dmz/ospf/a.key}\n          - auth: {key_file: /etc/dmz/ospf/b.key}\n"

const theValue = "Zx-hunter2-QQ-9f3a"

// secretFixture is a service whose root and configuration are a temp directory with secretCfg on disk.
func secretFixture(t *testing.T) (*Service, string) {
	t.Helper()
	s, cfg := newService(t)
	s.Root = t.TempDir()
	if err := os.WriteFile(cfg, []byte(secretCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return s, s.Root
}

// sock sends a request as the unix socket does: no TLS state, no peer address.
func sock(h http.Handler, method, path, body string, hdr ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.RemoteAddr = "@"
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func putBody(value string, force bool) string {
	b, _ := json.Marshal(map[string]any{"value": value, "force": force})
	return string(b)
}

// TestSecretPut_RAPI10_AtomicMode0600InTheKindsDirectory : the file is the one the key names, mode 0600, in its directory (0700; /etc/dmz/ha 0750), holding the value and a newline; the
// answer has no value.
func TestSecretPut_RAPI10_AtomicMode0600InTheKindsDirectory(t *testing.T) {
	s, root := secretFixture(t)
	h := TrustScopeHeader(Handler(s))
	for _, tc := range []struct{ key, path string }{
		{"ha.auth_pass_file", "/etc/dmz/ha/vrrp.secret"},
		{"routing.ospf.areas[0].interfaces[1].auth.key_file", "/etc/dmz/ospf/b.key"},
		{"admin.peer.api_token_file", "/etc/dmz/peer/api.token"}, // not in the config: the Table default
	} {
		t.Run(tc.key, func(t *testing.T) {
			rec := sock(h, "PUT", "/v1/secrets/"+tc.key, putBody(theValue, false))
			if rec.Code != 200 {
				t.Fatalf("%d %s", rec.Code, rec.Body)
			}
			if strings.Contains(rec.Body.String(), theValue) {
				t.Errorf("the answer holds the value: %s", rec.Body)
			}
			real := filepath.Join(root, tc.path)
			fi, err := os.Lstat(real)
			if err != nil {
				t.Fatal(err)
			}
			if fi.Mode().Perm() != 0o600 || !fi.Mode().IsRegular() {
				t.Errorf("mode %v", fi.Mode())
			}
			if di, _ := os.Stat(filepath.Dir(real)); uint32(di.Mode().Perm()) != secretfiles.DirMode(filepath.Dir(tc.path)) { // R-SEC-41: /etc/dmz/ha 0750, the others 0700
				t.Errorf("dir mode %v", di.Mode())
			}
			if b, _ := os.ReadFile(real); string(b) != theValue+"\n" {
				t.Errorf("content %q", b)
			}
			ents, _ := os.ReadDir(filepath.Dir(real))
			for _, e := range ents {
				if strings.HasPrefix(e.Name(), ".dmz-secret-") {
					t.Errorf("temp file left: %s", e.Name())
				}
			}
		})
	}
}

// TestSecretPut_RAPI10_ForceSemantics : an existing value is not replaced without force (409, file unchanged, also behind a symlink); with force it is.
func TestSecretPut_RAPI10_ForceSemantics(t *testing.T) {
	s, root := secretFixture(t)
	h := TrustScopeHeader(Handler(s))
	path := filepath.Join(root, "/etc/dmz/ha/vrrp.secret")
	if rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody("first-value", false)); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody("second-value", false))
	if rec.Code != 409 {
		t.Fatalf("want 409, got %d %s", rec.Code, rec.Body)
	}
	if strings.Contains(rec.Body.String(), "value-") {
		t.Errorf("the 409 holds a value: %s", rec.Body)
	}
	if b, _ := os.ReadFile(path); string(b) != "first-value\n" {
		t.Errorf("file changed without force: %q", b)
	}
	rec = sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody("second-value", true))
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"replaced":true`) {
		t.Fatalf("force: %d %s", rec.Code, rec.Body)
	}
	if b, _ := os.ReadFile(path); string(b) != "second-value\n" {
		t.Errorf("file not replaced: %q", b)
	}
	// a symlink at the name is never followed without force
	heDir := filepath.Join(root, "/etc/dmz/he")
	if err := os.MkdirAll(heDir, 0o700); err != nil {
		t.Fatal(err)
	}
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, filepath.Join(heDir, "update.secret")); err != nil {
		t.Fatal(err)
	}
	if rec := sock(h, "PUT", "/v1/secrets/wan.ipv6.tunnel.update.password_file", putBody("x-value", false)); rec.Code != 409 {
		t.Errorf("symlink: %d %s", rec.Code, rec.Body)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep\n" {
		t.Errorf("the symlink target was written: %q", b)
	}
}

// TestSecretPut_RAPI10_ConfinedAndValidated : an unknown key is 404, a path outside the kind's directory is refused and nothing is written, a bad value is 400 and
// the answer never quotes the body; a body over the limit is 413.
func TestSecretPut_RAPI10_ConfinedAndValidated(t *testing.T) {
	s, root := secretFixture(t)
	h := TrustScopeHeader(Handler(s))
	if rec := sock(h, "PUT", "/v1/secrets/no.such_file", putBody("v", false)); rec.Code != 404 {
		t.Errorf("unknown key: %d", rec.Code)
	}
	if rec := sock(h, "PUT", "/v1/secrets/routing.ospf.areas[0].interfaces[7].auth.key_file", putBody("v", false)); rec.Code != 404 {
		t.Errorf("list item that is not there: %d", rec.Code)
	}
	for _, tc := range []struct {
		name, body string
		code       int
	}{
		{"empty", putBody("", false), 400},
		{"newline", putBody("a\nb", false), 400},
		{"too long", putBody(strings.Repeat("a", MaxSecretValue+1), false), 400},
		{"no value", `{"force":true}`, 400},
		{"not json", "hunter2-not-json " + theValue, 400},
		{"over 16 KiB", putBody(strings.Repeat("a", MaxSecretBody), false), 413},
		{"wrong type", `{"value": ["` + theValue + `"]}`, 400},
		{"trailing nl", putBody("fine-value\n", false), 200},
		{"second again", putBody("fine-value", false), 409},
	} {
		rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", tc.body)
		if rec.Code != tc.code {
			t.Errorf("%s: %d %s", tc.name, rec.Code, rec.Body)
		}
		if strings.Contains(rec.Body.String(), theValue) || strings.Contains(rec.Body.String(), "hunter2") {
			t.Errorf("%s: the answer quotes the body: %s", tc.name, rec.Body)
		}
	}
	if b, _ := os.ReadFile(filepath.Join(root, "/etc/dmz/ha/vrrp.secret")); string(b) != "fine-value\n" {
		t.Errorf("the trailing newline is dropped and one is written: %q", b)
	}
	// a config that names a path outside the kind's directory: refused, nothing is written there
	bad := "ha:\n  auth_pass_file: /etc/dmz/other/vrrp.secret\n"
	if err := os.WriteFile(s.ConfigPath, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody("v-value", false))
	if rec.Code != 403 {
		t.Errorf("confine: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Lstat(filepath.Join(root, "/etc/dmz/other")); err == nil {
		t.Errorf("a directory outside the kind's was made")
	}
}

// TestSecretPut_RSEC43_TLSAndAdminOnly : a request that is neither TLS nor the unix socket is refused; a scope below admin is refused, on the socket (the key's scope)
// and on the listener (the token's); the admin scope over TLS writes.
func TestSecretPut_RSEC43_TLSAndAdminOnly(t *testing.T) {
	s, root := secretFixture(t)
	path := filepath.Join(root, "/etc/dmz/ha/vrrp.secret")
	h := TrustScopeHeader(Handler(s))

	// plain network request: no TLS, a peer address
	req := httptest.NewRequest("PUT", "/v1/secrets/ha.auth_pass_file", strings.NewReader(putBody(theValue, false)))
	req.RemoteAddr = "192.0.2.9:5555"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != 403 {
		t.Errorf("non-TLS: %d %s", rec.Code, rec.Body)
	}
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("a non-TLS request wrote the file")
	}

	// the key's scope on the socket
	for _, sc := range []string{"read", "plan", "apply", "peer", "events", "bogus"} {
		if rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false), ScopeHeader, sc); rec.Code != 403 {
			t.Errorf("socket scope %s: %d", sc, rec.Code)
		}
	}
	if _, err := os.Lstat(path); err == nil {
		t.Fatal("a scope below admin wrote the file")
	}
	if rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false), ScopeHeader, "admin"); rec.Code != 200 {
		t.Errorf("socket admin: %d %s", rec.Code, rec.Body)
	}

	// tokens over TLS
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	chain := (&Audit{Path: filepath.Join(dir, "audit.log")}).Middleware("", RequireToken(tk, Handler(s)))
	do := func(token string, force bool) int {
		req := httptest.NewRequest("PUT", "/v1/secrets/ha.sync_key_file", strings.NewReader(putBody(theValue, force)))
		req.TLS = &tls.ConnectionState{}
		req.RemoteAddr = "192.0.2.9:5555"
		req.Header.Set("Authorization", "Bearer "+token)
		rec := httptest.NewRecorder()
		chain.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, sc := range []string{"read", "plan", "apply", "admin"} {
		secret, _, err := tk.Create("t-"+sc, sc)
		if err != nil {
			t.Fatal(err)
		}
		want := 403
		if sc == "admin" {
			want = 200
		}
		if code := do(secret, false); code != want {
			t.Errorf("token %s: %d, want %d", sc, code, want)
		}
	}
	// an unauthenticated request is refused before anything is written
	if code := do("not-a-token", true); code != 401 {
		t.Errorf("unknown token: %d", code)
	}
}

// TestSecretPut_RSEC42_TheValueIsInNoOutput : after a write the value is in no response (the write, the presence check, the configuration, a plan, the errors), no audit
// line, and the audit line of the write carries no hash of the body and is at level alert.
func TestSecretPut_RSEC42_TheValueIsInNoOutput(t *testing.T) {
	s, root := secretFixture(t)
	dir := t.TempDir()
	audit := &Audit{Path: filepath.Join(dir, "audit.log")}
	h := audit.Middleware("root(socket)", TrustScopeHeader(Handler(s)))
	var outputs []string
	take := func(rec *httptest.ResponseRecorder) { outputs = append(outputs, rec.Body.String()) }

	take(sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false)))
	take(sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false))) // 409
	take(sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, true)))
	take(sock(h, "PUT", "/v1/secrets/nope", putBody(theValue, true)))
	take(sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", `{"value": "`+theValue+`", "force": "yes"}`)) // type error
	take(sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", `{"value": "`+theValue))                      // syntax error
	take(sock(h, "GET", "/v1/secrets", ""))
	take(sock(h, "GET", "/v1/secrets/ha.auth_pass_file", ""))
	take(sock(h, "GET", "/v1/config", ""))
	take(sock(h, "POST", "/v1/plan", secretCfg))
	take(sock(h, "POST", "/v1/validate", secretCfg))
	take(sock(h, "GET", "/v1/status", ""))
	for i, o := range outputs {
		if strings.Contains(o, theValue) {
			t.Errorf("output %d holds the value: %s", i, o)
		}
	}
	line, err := os.ReadFile(audit.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(line), theValue) {
		t.Errorf("the audit log holds the value")
	}
	for _, l := range strings.Split(strings.TrimSpace(string(line)), "\n") {
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatal(err)
		}
		if m["method"] == "PUT" {
			if _, has := m["body_sha256"]; has {
				t.Errorf("a secret write's audit line carries a body hash: %s", l)
			}
			if m["level"] != "alert" {
				t.Errorf("a secret write's audit line is not at level alert: %s", l)
			}
			if m["path"] == nil || m["actor"] == nil || m["status"] == nil {
				t.Errorf("audit line lacks the actor, path or status: %s", l)
			}
		}
	}
	// the value is in exactly one place: the file
	if b, _ := os.ReadFile(filepath.Join(root, "/etc/dmz/ha/vrrp.secret")); string(b) != theValue+"\n" {
		t.Errorf("file %q", b)
	}
	// and the configuration on disk was not changed by a write
	if b, _ := os.ReadFile(s.ConfigPath); string(b) != secretCfg {
		t.Errorf("a secret write changed the configuration")
	}
}

// TestSecretPresence_RAPI11_SetSizeClassMtimeNeverContent : GET /v1/secrets lists the references of the configuration with set false before and true after a write, a size
// class and an mtime, and carries nothing of the content: no value, no hash, no exact size; each entry has only the documented fields.
func TestSecretPresence_RAPI11_SetSizeClassMtimeNeverContent(t *testing.T) {
	s, _ := secretFixture(t)
	h := TrustScopeHeader(Handler(s))
	type entry map[string]any
	list := func() []entry {
		rec := sock(h, "GET", "/v1/secrets", "")
		if rec.Code != 200 {
			t.Fatalf("%d %s", rec.Code, rec.Body)
		}
		var out struct{ Secrets []entry }
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.Secrets
	}
	before := list()
	if len(before) != 4 {
		t.Fatalf("want 4 references, got %d: %v", len(before), before)
	}
	wantKeys := []string{"ha.auth_pass_file", "wan.ipv6.tunnel.update.password_file", "routing.ospf.areas[0].interfaces[0].auth.key_file", "routing.ospf.areas[0].interfaces[1].auth.key_file"}
	for i, e := range before {
		if e["key"] != wantKeys[i] && i < 2 {
			t.Errorf("entry %d key %v", i, e["key"])
		}
		if e["set"] != false || e["status"] != "missing" || e["size_class"] != "none" {
			t.Errorf("before: %v", e)
		}
		if _, has := e["mtime"]; has {
			t.Errorf("mtime without a file: %v", e)
		}
	}
	if rec := sock(h, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false)); rec.Code != 200 {
		t.Fatal(rec.Body)
	}
	allowed := map[string]bool{"key": true, "path": true, "kind": true, "purpose": true, "set": true, "status": true, "size_class": true, "mtime": true}
	for _, e := range list() {
		for k := range e {
			if !allowed[k] {
				t.Errorf("undocumented field %q in %v", k, e)
			}
		}
		if e["key"] == "ha.auth_pass_file" {
			if e["set"] != true || e["status"] != "ok" || e["size_class"] != "medium" || e["mtime"] == nil {
				t.Errorf("after: %v", e)
			}
		} else if e["set"] != false {
			t.Errorf("another secret reads as set: %v", e)
		}
	}
	rec := sock(h, "GET", "/v1/secrets/ha.auth_pass_file", "")
	body := rec.Body.String()
	if rec.Code != 200 || strings.Contains(body, theValue) || strings.Contains(body, `"size":`) {
		t.Errorf("single: %d %s", rec.Code, body)
	}
	if rec := sock(h, "GET", "/v1/secrets/not.a_key", ""); rec.Code != 404 {
		t.Errorf("unknown key: %d", rec.Code)
	}
	// a file with a too-open mode is still a supplied value, and says so
	if err := os.Chmod(filepath.Join(s.Root, "/etc/dmz/ha/vrrp.secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	var one entry
	_ = json.Unmarshal(sock(h, "GET", "/v1/secrets/ha.auth_pass_file", "").Body.Bytes(), &one)
	if one["set"] != true || one["status"] != "bad-mode" {
		t.Errorf("bad mode: %v", one)
	}
}

// TestSecretPresence_RAPI11_NeedsApplyScope : the presence check is refused below the apply scope on the listener.
func TestSecretPresence_RAPI11_NeedsApplyScope(t *testing.T) {
	s, _ := secretFixture(t)
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	chain := RequireToken(tk, Handler(s))
	for sc, want := range map[string]int{"read": 403, "plan": 403, "apply": 200, "admin": 200} {
		secret, _, _ := tk.Create("t-"+sc, sc)
		for _, p := range []string{"/v1/secrets", "/v1/secrets/ha.auth_pass_file"} {
			req := httptest.NewRequest("GET", p, nil)
			req.TLS = &tls.ConnectionState{}
			req.Header.Set("Authorization", "Bearer "+secret)
			rec := httptest.NewRecorder()
			chain.ServeHTTP(rec, req)
			if rec.Code != want {
				t.Errorf("%s %s: %d, want %d", sc, p, rec.Code, want)
			}
		}
	}
}

// TestSecretPut_QSEC8_ProvisioningApplyTokenWrites is Q-SEC-8 A: on the provisioning listener (R-SEC-48) the webbs token's apply scope writes a secret
// the configuration references; the same scope on any other listener is refused, a key the configuration does not reference is still refused, and no
// other admin path opens to it.
func TestSecretPut_QSEC8_ProvisioningApplyTokenWrites(t *testing.T) {
	s, root := secretFixture(t)
	dir := t.TempDir()
	tk := &Tokens{Path: filepath.Join(dir, "tokens.json")}
	apply, _, err := tk.Create("provision-webbs", "apply")
	if err != nil {
		t.Fatal(err)
	}
	inner := RequireToken(tk, AsLocalRoot(Handler(s)))
	prov := markProvisioning(inner)
	do := func(h http.Handler, method, path, body string) int {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{}
		req.RemoteAddr = "127.0.0.1:5555"
		req.Header.Set("Authorization", "Bearer "+apply)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := do(inner, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false)); code != 403 {
		t.Errorf("apply token, ordinary listener: %d, want 403", code)
	}
	if _, err := os.Lstat(filepath.Join(root, "/etc/dmz/ha/vrrp.secret")); err == nil {
		t.Fatal("the ordinary listener wrote the secret")
	}
	if code := do(prov, "PUT", "/v1/secrets/ha.auth_pass_file", putBody(theValue, false)); code != 200 {
		t.Errorf("apply token, provisioning listener: %d, want 200", code)
	}
	if code := do(prov, "PUT", "/v1/secrets/no.such_key", putBody(theValue, false)); code != 404 {
		t.Errorf("an unreferenced key on the provisioning listener: %d, want 404", code)
	}
	if code := do(prov, "POST", "/v1/tokens", `{"name":"x","scope":"admin"}`); code != 403 {
		t.Errorf("another admin path on the provisioning listener: %d, want 403", code)
	}
}
