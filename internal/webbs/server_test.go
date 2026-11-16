// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// TestNew_LoopbackOnly_RWEBBS1: the server starts only on a loopback address (Q-API-2: reached through an SSH port forward).
func TestNew_LoopbackOnly_RWEBBS1(t *testing.T) {
	for _, tc := range []struct {
		addr string
		ok   bool
	}{
		{"127.0.0.1:8444", true},
		{"[::1]:8444", true},
		{"0.0.0.0:8444", false},
		{"192.168.1.1:8444", false},
		{"[::]:8444", false},
		{"fw.example.net:8444", false},
		{"8444", false},
	} {
		_, err := New(Options{Listen: tc.addr, OutDir: t.TempDir(), StateDir: t.TempDir()})
		if (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", tc.addr, err, tc.ok)
		}
	}
}

// TestCode_Shape_RWEBBS1: the code is eight characters from the alphabet that has no look-alikes.
func TestCode_Shape_RWEBBS1(t *testing.T) {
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

// TestHeaders_RWEBBS1: every answer carries the policy (no script, no framing, no cache) and the form needs a session.
func TestHeaders_RWEBBS1(t *testing.T) {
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
	} {
		if !strings.Contains(rec.Header().Get(k), want) {
			t.Errorf("%s = %q, want %q", k, rec.Header().Get(k), want)
		}
	}
}
