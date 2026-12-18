// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
)

// R-API-25, R-SEC-53, R-SEC-54: the network listener takes a web session: the page loads without one, every /v1 route needs one (or a token), the
// session's role is its scope, a change needs the CSRF header, logout ends it, and the audit log keeps no hash of a login body.
func TestSession_RAPI25_LoginCSRFScopeAndAudit(t *testing.T) {
	s, _ := newService(t)
	dir := t.TempDir()
	web := webauth.New(filepath.Join(dir, "web-users.json"))
	if err := web.Users.Add("alex", "apply", "correct horse battery", time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := web.Users.Add("rita", "read", "correct horse battery", time.Now()); err != nil {
		t.Fatal(err)
	}
	audit := &Audit{Path: filepath.Join(dir, "audit.log")}
	h := NetworkHandler(&Tokens{Path: filepath.Join(dir, "tokens.json")}, web, audit, Handler(s))

	do := func(method, path, body, cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.10:40000"
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: cookie})
		}
		if csrf != "" {
			r.Header.Set(webauth.CSRFHeader, csrf)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	login := func(user string) (string, string) {
		w := do("POST", SessionPath, `{"user":"`+user+`","password":"correct horse battery"}`, "", "")
		if w.Code != 200 {
			t.Fatalf("login %s: %d %s", user, w.Code, w.Body)
		}
		var v struct{ CSRF, Role string }
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		c := w.Result().Cookies()
		if len(c) != 1 || c[0].Name != webauth.CookieName || !c[0].HttpOnly || c[0].SameSite != http.SameSiteStrictMode || c[0].Secure || v.CSRF == "" {
			t.Fatalf("cookie %+v, body %s", c, w.Body)
		}
		return c[0].Value, v.CSRF
	}

	if w := do("GET", "/ui/", "", "", ""); w.Code != 200 {
		t.Errorf("the page needs a login: %d", w.Code)
	}
	if w := do("GET", "/v1/status", "", "", ""); w.Code != 401 {
		t.Errorf("status without a session: %d", w.Code)
	}
	if w := do("POST", SessionPath, `{"user":"alex","password":"wrong password"}`, "", ""); w.Code != 401 || len(w.Result().Cookies()) != 0 {
		t.Errorf("wrong password: %d %v", w.Code, w.Result().Cookies())
	}
	id, csrf := login("alex")
	if w := do("GET", "/v1/status", "", id, ""); w.Code != 200 {
		t.Errorf("status with a session: %d %s", w.Code, w.Body)
	}
	if w := do("GET", SessionPath, "", id, ""); w.Code != 200 || !strings.Contains(w.Body.String(), `"user":"alex"`) {
		t.Errorf("who: %d %s", w.Code, w.Body)
	}
	if w := do("POST", "/v1/validate", "hostname: x\n", id, ""); w.Code != 403 {
		t.Errorf("a change without the CSRF header: %d", w.Code)
	}
	if w := do("POST", "/v1/validate", "hostname: x\n", id, "not-the-token"); w.Code != 403 {
		t.Errorf("a change with a wrong CSRF header: %d", w.Code)
	}
	if w := do("POST", "/v1/validate", "hostname: x\n", id, csrf); w.Code != 200 && w.Code != 422 {
		t.Errorf("a change with the CSRF header: %d %s", w.Code, w.Body)
	}
	if w := do("GET", "/v1/tokens", "", id, ""); w.Code != 403 {
		t.Errorf("an apply user reached an admin route: %d", w.Code)
	}
	rid, rcsrf := login("rita")
	if w := do("POST", "/v1/rollback", "", rid, rcsrf); w.Code != 403 {
		t.Errorf("a read user may roll back: %d", w.Code)
	}
	if w := do("DELETE", SessionPath, "", id, ""); w.Code != 403 {
		t.Errorf("logout without the CSRF header: %d", w.Code)
	}
	if w := do("DELETE", SessionPath, "", id, csrf); w.Code != 200 {
		t.Errorf("logout: %d", w.Code)
	}
	if w := do("GET", "/v1/status", "", id, ""); w.Code != 401 {
		t.Errorf("status after logout: %d", w.Code)
	}

	b, _ := os.ReadFile(audit.Path)
	var logins int
	for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		var f map[string]any
		if json.Unmarshal([]byte(l), &f) != nil {
			t.Fatalf("audit line %q", l)
		}
		if f["path"] == SessionPath && f["method"] == "POST" {
			logins++
			if _, ok := f["body_sha256"]; ok {
				t.Errorf("a login body is hashed in the audit log: %s", l)
			}
			if !strings.HasPrefix(f["actor"].(string), "web:") || f["source"] == "" {
				t.Errorf("login line %s", l)
			}
		}
	}
	if logins != 3 || strings.Contains(string(b), "correct horse") {
		t.Errorf("%d login lines (want 3: one failure, two logins), or a password in the log:\n%s", logins, b)
	}
}
