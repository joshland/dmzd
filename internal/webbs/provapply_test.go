// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeDaemon is the provisioning listener: TLS, a bearer token, /v1/apply, /v1/confirm and /v1/rollback.
type fakeDaemon struct {
	mu    sync.Mutex
	calls []string
	body  map[string]map[string]any
	srv   *httptest.Server
	cert  string
}

func newFakeDaemon(t *testing.T, token string) *fakeDaemon {
	t.Helper()
	d := &fakeDaemon{body: map[string]map[string]any{}}
	d.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, `{"error":"unknown token"}`, http.StatusUnauthorized)
			return
		}
		b, _ := io.ReadAll(r.Body)
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)
		d.mu.Lock()
		d.calls = append(d.calls, r.URL.Path)
		d.body[r.URL.Path] = m
		d.mu.Unlock()
		switch r.URL.Path {
		case "/v1/apply":
			_, _ = w.Write([]byte(`{"pending":{"id":"p-42","deadline":"2026-12-06T12:05:00Z"},"report":{"non_fatal":["warning: secret /etc/dmz/he/update.secret is missing"]}}`))
		case "/v1/confirm":
			if m["id"] != "p-42" {
				http.Error(w, `{"error":"no such pending apply"}`, http.StatusConflict)
				return
			}
			_, _ = w.Write([]byte(`{"confirmed":true}`))
		default:
			_, _ = w.Write([]byte(`{"rolled_back":true}`))
		}
	}))
	t.Cleanup(d.srv.Close)
	d.cert = filepath.Join(t.TempDir(), "api.crt")
	if err := os.WriteFile(d.cert, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: d.srv.Certificate().Raw}), 0o644); err != nil {
		t.Fatal(err)
	}
	return d
}

// TestProvisionApply_RWEB73_ApplyConfirmThroughTheListener: without the token the review offers no apply; with it, Apply sends this node's document
// with node_writable and the token, shows the deadline and the daemon's warnings, and Confirm sends the pending id; a red box sends nothing, and a
// listener with another certificate is refused.
func TestProvisionApply_RWEB73_ApplyConfirmThroughTheListener(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	if strings.Contains(f.do(http.MethodGet, "/review", nil, nil).Body.String(), `action="/review/apply"`) {
		t.Fatal("an apply button without the token")
	}
	if rec := f.do(http.MethodPost, "/review/apply", url.Values{}, nil); rec.Code != http.StatusConflict {
		t.Fatalf("apply without the token: %d", rec.Code)
	}
	d := newFakeDaemon(t, "tok-1")
	f.s.opt.ApplyAPI, f.s.opt.ApplyToken, f.s.opt.APICert = d.srv.URL, "tok-1", d.cert
	if !strings.Contains(f.do(http.MethodGet, "/review", nil, nil).Body.String(), `action="/review/apply"`) {
		t.Fatal("no apply button with the token")
	}
	body := text(f.do(http.MethodPost, "/review/apply", url.Values{}, nil).Body.String())
	if !strings.Contains(body, "Waiting for your confirm") || !strings.Contains(body, "secret /etc/dmz/he/update.secret is missing") {
		t.Fatalf("after apply:\n%s", body)
	}
	ab := d.body["/v1/apply"]
	if ab["node_writable"] != true || !strings.Contains(ab["document"].(string), "hostname:") {
		t.Errorf("apply body %v", ab)
	}
	body = text(f.do(http.MethodPost, "/review/confirm", url.Values{}, nil).Body.String())
	if !strings.Contains(body, "Confirmed") || d.body["/v1/confirm"]["id"] != "p-42" {
		t.Errorf("confirm:\n%s\n%v", body, d.body["/v1/confirm"])
	}
	if rec := f.do(http.MethodPost, "/review/confirm", url.Values{}, nil); rec.Code != http.StatusConflict {
		t.Errorf("a second confirm with nothing waiting: %d", rec.Code)
	}
	// a red box: nothing reaches the daemon
	n := len(d.calls)
	f.s.mu.Lock()
	f.s.edit.YAML = "hostname: x\nwan: {}\n"
	f.s.mu.Unlock()
	if body := text(f.do(http.MethodPost, "/review/apply", url.Values{}, nil).Body.String()); !strings.Contains(body, "nothing was applied") || len(d.calls) != n {
		t.Errorf("an invalid draft was applied (%d calls):\n%s", len(d.calls)-n, body)
	}
	// another certificate: refused before any request is sent
	f.s.opt.APICert = otherCert(t)
	f.deviceDone()
	if body := text(f.do(http.MethodPost, "/review/apply", url.Values{}, nil).Body.String()); !strings.Contains(body, "did not answer") || len(d.calls) != n {
		t.Errorf("a listener with another certificate was used:\n%s", body)
	}
}

// otherCert is a self-signed certificate that is not the test server's (every httptest TLS server serves the same one).
func otherCert(t *testing.T) string {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "other"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "other.crt")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}
