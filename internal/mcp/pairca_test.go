// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// TestSetup_RAPI22_WritesThePairCAAsCAFile: on a pair node with the pair CA, `dmz-mcp setup` writes the CA certificate (public) beside the config and
// sets ca_file next to the pin; on a standalone firewall it sets the pin alone, as before.
func TestSetup_RAPI22_WritesThePairCAAsCAFile(t *testing.T) {
	st := newSetupTest(t)
	ca, err := pairca.New("pair", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	st.fw.ca = append(append([]byte{}, ca.CertPEM...), '\n')
	if code, _, errs := st.setup(st.base()...); code != 0 {
		t.Fatalf("exit %d: %s", code, errs)
	}
	cfgPath := filepath.Join(st.home, ".config", "dmz", "mcp.json")
	c, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if c.CAFile != filepath.Join(st.home, ".config", "dmz", "pair-ca.pem") || c.CertSHA256 != st.pin {
		t.Fatalf("ca_file %q, cert_sha256 %q", c.CAFile, c.CertSHA256)
	}
	if b, _ := os.ReadFile(c.CAFile); strings.TrimSpace(string(b)) != strings.TrimSpace(string(ca.CertPEM)) || strings.Contains(string(b), "PRIVATE") {
		t.Fatalf("the CA file holds %q", b)
	}

	st2 := newSetupTest(t)
	if code, _, errs := st2.setup(st2.base()...); code != 0 {
		t.Fatalf("standalone: exit %d: %s", code, errs)
	}
	c2, err := LoadConfig(filepath.Join(st2.home, ".config", "dmz", "mcp.json"))
	if err != nil || c2.CAFile != "" {
		t.Fatalf("standalone: %v ca_file %q", err, c2.CAFile)
	}
}

// TestClient_RAPI22_CAFileTrustsEveryNodeOfThePair: with ca_file, a certificate the pair CA issued for the URL's host is accepted whatever the pin
// (a renewal, the other node, the VIP); another CA's certificate or one for another host is refused unless it is the pinned one; a config with
// ca_file may leave cert_sha256 out.
func TestClient_RAPI22_CAFileTrustsEveryNodeOfThePair(t *testing.T) {
	now := time.Now()
	ca, _ := pairca.New("pair", now)
	other, _ := pairca.New("other", now)
	dir := t.TempDir()
	caFile := filepath.Join(dir, "pair-ca.pem")
	if err := os.WriteFile(caFile, ca.CertPEM, 0o644); err != nil {
		t.Fatal(err)
	}
	serve := func(by *pairca.CA, ip string) *httptest.Server {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, err := by.Issue(&k.PublicKey, pairca.Names{IPs: []netip.Addr{netip.MustParseAddr(ip)}}, now)
		if err != nil {
			t.Fatal(err)
		}
		srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
		srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		return srv
	}
	cases := []struct {
		name string
		srv  *httptest.Server
		ok   bool
	}{
		{"the pair CA, the URL's host", serve(ca, "127.0.0.1"), true},
		{"another CA", serve(other, "127.0.0.1"), false},
		{"the pair CA, another host", serve(ca, "127.0.0.2"), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cl := &Client{URL: tc.srv.URL, Pin: strings.Repeat("0", 64), CAFile: caFile}
			_, err := cl.Do(context.Background(), "GET", "/v1/status", "", "tok", nil)
			if (err == nil) != tc.ok {
				t.Fatalf("err %v, want ok=%v", err, tc.ok)
			}
		})
	}
	cfg := filepath.Join(dir, "mcp.json")
	raw, _ := json.Marshal(map[string]any{"url": "https://10.0.0.2:8443", "ca_file": caFile, "token_file": filepath.Join(dir, "t")})
	if err := os.WriteFile(cfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(cfg); err != nil {
		t.Fatalf("ca_file without cert_sha256: %v", err)
	}
}
