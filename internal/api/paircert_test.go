// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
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

// caServer is a TLS server whose certificate the CA issued for names, valid from now.
func caServer(t *testing.T, ca *pairca.CA, now time.Time, ips ...string) *httptest.Server {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	var n pairca.Names
	for _, s := range ips {
		n.IPs = append(n.IPs, netip.MustParseAddr(s))
	}
	n.DNS = []string{"dmzd"}
	der, err := ca.Issue(&k.PublicKey, n, now)
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: k}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}

// TestPeerClient_RAPI21_PairCAAndNameElseThePin: the peer sync accepts the peer's certificate when it chains to this node's pair CA and names the
// address dialled (no pin needed, so a renewal changes nothing), refuses another CA, another name and an expired certificate, and still accepts the
// pinned leaf of a peer that has no CA certificate yet (the upgrade window, R-HA-31).
func TestPeerClient_RAPI21_PairCAAndNameElseThePin(t *testing.T) {
	now := time.Now()
	ca, _ := pairca.New("pair", now)
	other, _ := pairca.New("other", now)
	pinOf := func(s *httptest.Server) string {
		x := sha256.Sum256(s.Certificate().Raw)
		return hex.EncodeToString(x[:])
	}
	good := caServer(t, ca, now, "127.0.0.1")
	foreign := caServer(t, other, now, "127.0.0.1")
	wrongName := caServer(t, ca, now, "127.0.0.9")
	expired := caServer(t, ca, now.Add(-2*pairca.NodeValidity), "127.0.0.1")
	cases := []struct {
		name string
		srv  *httptest.Server
		pin  string
		ca   bool
		ok   bool
	}{
		{"the pair CA, the dialled address, a stale pin", good, strings.Repeat("0", 64), true, true},
		{"the pair CA and no pin at all", good, "", true, true},
		{"another CA", foreign, "", true, false},
		{"a certificate for another address", wrongName, "", true, false},
		{"expired", expired, "", true, false},
		{"a pinned peer without a CA certificate (upgrade window)", foreign, pinOf(foreign), true, true},
		{"no CA on this node: the pin alone", good, pinOf(good), false, true},
		{"no CA on this node, a wrong pin", good, strings.Repeat("0", 64), false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pc := &PeerClient{BaseURL: tc.srv.URL, Token: "x", CertSHA256: tc.pin}
			if tc.ca {
				pc.CA = ca.Pool()
			}
			err := pc.Do(context.Background(), "GET", "/v1/sync/shared", nil, nil)
			if (err == nil) != tc.ok {
				t.Fatalf("err %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

// TestPairCert_RAPI20_IssuesFromTheCAAndTheListenerServesTheNewOne: without a CA nothing changes (a standalone node keeps its self-signed
// certificate, R-API-3); with the CA the daemon's tick issues the node certificate for the document's names with the node's own key, and the
// reloader serves the new certificate at the next handshake without a restart.
func TestPairCert_RAPI20_IssuesFromTheCAAndTheListenerServesTheNewOne(t *testing.T) {
	root := t.TempDir()
	doc, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	crt, key := filepath.Join(root, "api.crt"), filepath.Join(root, "api.key")
	if _, err := EnsureCert(crt, key, net.ParseIP("10.0.0.1")); err != nil {
		t.Fatal(err)
	}
	keyBefore, _ := os.ReadFile(key)
	r := &CertReloader{CertFile: crt, KeyFile: key}
	first, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	var logs []string
	pc := &PairCert{Root: root, CertFile: crt, KeyFile: key, Live: func() ([]byte, error) { return doc, nil }, Log: func(s string) { logs = append(logs, s) }}
	if why := pc.Tick(); why != "" {
		t.Fatalf("no CA: issued %q", why)
	}
	ca, _, err := pairca.Ensure(root, "fw", time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if why := pc.Tick(); why != "not signed by the pair CA" {
		t.Fatalf("with the CA: %q", why)
	}
	if why := pc.Tick(); why != "" {
		t.Fatalf("a second tick issued again: %q", why)
	}
	if k, _ := os.ReadFile(key); string(k) != string(keyBefore) {
		t.Fatal("the node's key was replaced")
	}
	time.Sleep(10 * time.Millisecond) // a different mtime on file systems with a coarse clock
	now, err := r.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(now.Certificate[0]) == string(first.Certificate[0]) {
		t.Fatal("the listener still serves the old certificate")
	}
	leaf, _ := x509.ParseCertificate(now.Certificate[0])
	if err := leaf.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("served certificate: %v", err)
	}
	if len(logs) != 1 || !strings.Contains(logs[0], "R-API-20") {
		t.Fatalf("logs %q", logs)
	}
	// a half-written renewal keeps the last good certificate
	_ = os.WriteFile(crt, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("junk")}), 0o644)
	if again, err := r.GetCertificate(nil); err != nil || string(again.Certificate[0]) != string(now.Certificate[0]) {
		t.Fatalf("a broken file: %v", err)
	}
}

// TestListener_RAPI20_ServesTheRenewedCertificateToAClientWithoutAServerName: a listener that opened with the certificate of before (the old overlay
// address, the bed's V20) serves the one the pair CA issued afterwards to a client that dials an address and sends no server name, as the peer sync
// does. crypto/tls ignores GetCertificate for such a client while static Certificates are set.
func TestListener_RAPI20_ServesTheRenewedCertificateToAClientWithoutAServerName(t *testing.T) {
	dir := t.TempDir()
	now := time.Now()
	ca, _ := pairca.New("pair", now)
	crt, key := filepath.Join(dir, "api.crt"), filepath.Join(dir, "api.key")
	old := pairca.Names{IPs: []netip.Addr{netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("fdbd:adff:82f9::2")}}
	if _, err := pairca.EnsureNodeCert(crt, key, ca, old, now); err != nil {
		t.Fatal(err)
	}
	l := &Listener{CertFile: crt, KeyFile: key, Tokens: &Tokens{Path: filepath.Join(dir, "tokens.json")}, Audit: &Audit{Path: filepath.Join(dir, "audit.log")},
		Handler: http.NotFoundHandler()}
	addr := freePort(t)
	l.Reconcile(addr)
	defer l.Close()
	// the new prefix: issued anew while the listener runs (ha peer setup's Prepare, or the daemon's tick)
	time.Sleep(10 * time.Millisecond)
	why, err := pairca.EnsureNodeCert(crt, key, ca, old.With(netip.MustParseAddr("fd5a:1c2d:3e4f::2")), now)
	if err != nil || why == "" {
		t.Fatalf("not issued anew: %q %v", why, err)
	}
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS13}) //nolint:gosec // the test reads what is served
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	leaf := conn.ConnectionState().PeerCertificates[0]
	if err := leaf.VerifyHostname("fd5a:1c2d:3e4f::2"); err != nil {
		t.Fatalf("the listener serves the certificate it opened with: %v", err)
	}
}
