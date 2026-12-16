// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
)

// R-SEC-50 (Q-WEB-16): a web user of role admin may write a secret the configuration references, over TLS, write-only; a user of role apply may not.
func TestSession_RSEC50_AdminWebUserWritesSecrets(t *testing.T) {
	s, cfg := newService(t)
	s.Root = t.TempDir() // the secret lands under the test's root, never in /etc
	node, err1 := os.ReadFile("../../examples/home/node.yml")
	shared, err2 := os.ReadFile("../../examples/home/dmzd.yml")
	doc, err3 := config.Merge(node, shared) // the home example references the DynDNS key
	if err := errors.Join(err1, err2, err3); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, doc, 0o640); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	web := webauth.New(filepath.Join(dir, "web-users.json"))
	for _, u := range []struct{ name, role string }{{"kim", "admin"}, {"alex", "apply"}} {
		if err := web.Users.Add(u.name, u.role, "correct horse battery", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	h := NetworkHandler(&Tokens{Path: filepath.Join(dir, "tokens.json")}, web, &Audit{Path: filepath.Join(dir, "audit.log")}, Handler(s))
	do := func(method, path, body, cookie, csrf string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.RemoteAddr = "192.0.2.10:40000"
		r.TLS = &tls.ConnectionState{}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: webauth.CookieName, Value: cookie})
			r.Header.Set(webauth.CSRFHeader, csrf)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	login := func(user string) (string, string) {
		w := do("POST", SessionPath, `{"user":"`+user+`","password":"correct horse battery"}`, "", "")
		var v struct{ CSRF string }
		_ = json.Unmarshal(w.Body.Bytes(), &v)
		c := w.Result().Cookies()
		if w.Code != 200 || len(c) != 1 {
			t.Fatalf("login %s: %d %s", user, w.Code, w.Body)
		}
		return c[0].Value, v.CSRF
	}
	kc, kx := login("kim")
	ac, ax := login("alex")

	var list struct{ Secrets []struct{ Key, Path string } }
	lw := do("GET", "/v1/secrets", "", kc, kx)
	_ = json.Unmarshal(lw.Body.Bytes(), &list)
	if len(list.Secrets) == 0 {
		t.Fatalf("the example references no secret: %d %s", lw.Code, lw.Body)
	}
	key, path := list.Secrets[0].Key, list.Secrets[0].Path
	body := `{"value":"s3cret-value","force":true}`

	tests := []struct {
		name         string
		cookie, csrf string
		want         int
	}{
		{"apply may not write a secret", ac, ax, http.StatusForbidden},
		{"admin may", kc, kx, http.StatusOK},
	}
	for _, tc := range tests {
		w := do("PUT", "/v1/secrets/"+key, body, tc.cookie, tc.csrf)
		if w.Code != tc.want {
			t.Errorf("%s: %d %s", tc.name, w.Code, w.Body)
		}
		if strings.Contains(w.Body.String(), "s3cret-value") {
			t.Errorf("%s: the answer echoes the secret", tc.name)
		}
	}
	if b, err := os.ReadFile(filepath.Join(s.Root, path)); err != nil || !strings.Contains(string(b), "s3cret-value") {
		t.Errorf("the secret file %s: %q %v", path, b, err)
	}
	if w := do("GET", "/v1/tokens", "", kc, kx); w.Code == http.StatusForbidden && strings.Contains(w.Body.String(), "may not") {
		t.Errorf("an admin web user has the admin scope: %d %s", w.Code, w.Body)
	}
}
