// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestNew_ListenChoice_RWEB14: the server listens on loopback by default; any other address (an interface, or all of them) needs the
// admin's network choice, and a host name is refused always.
func TestNew_ListenChoice_RWEB14(t *testing.T) {
	for _, tc := range []struct {
		addr    string
		network bool
		ok      bool
	}{
		{"127.0.0.1:8444", false, true},
		{"[::1]:8444", false, true},
		{"0.0.0.0:8444", false, false},
		{"0.0.0.0:8444", true, true},
		{"[::]:8444", true, true},
		{"192.168.1.1:8444", false, false},
		{"192.168.1.1:8444", true, true},
		{"fw.example.net:8444", true, false},
		{"8444", true, false},
	} {
		_, err := New(Options{Listen: tc.addr, Network: tc.network, OutDir: t.TempDir(), StateDir: t.TempDir()})
		if (err == nil) != tc.ok {
			t.Errorf("%s network=%v: err=%v, want ok=%v", tc.addr, tc.network, err, tc.ok)
		}
	}
}

// TestCode_Shape_RWEB2: the code is eight characters from the alphabet that has no look-alikes.
func TestCode_Shape_RWEB2(t *testing.T) {
	c, err := NewCode()
	if err != nil || len(c) != 8 {
		t.Fatalf("code %q err %v", c, err)
	}
	for _, r := range c {
		if strings.ContainsRune("01lo", r) {
			t.Fatalf("code %q has a look-alike", c)
		}
	}
}

// TestHeaders_RWEB3: every answer carries the policy (no script, no framing, no cache) and the form needs a session.
func TestHeaders_RWEB3(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	h := s.routes()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != "/login" {
		t.Fatalf("unauthenticated form: %d %s", rec.Code, rec.Header().Get("Location"))
	}
	for k, want := range map[string]string{
		"Content-Security-Policy": "default-src 'none'",
		"Cache-Control":           "no-store",
		"X-Content-Type-Options":  "nosniff",
		"Referrer-Policy":         "same-origin",
	} {
		if !strings.Contains(rec.Header().Get(k), want) {
			t.Errorf("%s = %q, want %q", k, rec.Header().Get(k), want)
		}
	}
}
