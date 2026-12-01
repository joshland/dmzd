// SPDX-License-Identifier: GPL-2.0-only

package pairca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var t0 = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func names(ips ...string) Names {
	var n Names
	for _, s := range ips {
		n.IPs = append(n.IPs, netip.MustParseAddr(s))
	}
	n.DNS = []string{"fw-a", "dmzd"}
	return n.norm()
}

func TestCA_RAPI18_MadeOnceSavedWithItsModes(t *testing.T) {
	root := t.TempDir()
	ca, created, err := Ensure(root, "fw-a", t0)
	if err != nil || !created {
		t.Fatalf("Ensure: %v created=%v", err, created)
	}
	if !ca.Cert.IsCA || ca.Cert.PublicKeyAlgorithm != x509.ECDSA || !strings.Contains(ca.Cert.Subject.CommonName, "fw-a") {
		t.Fatalf("the CA: IsCA=%v alg=%v cn=%q", ca.Cert.IsCA, ca.Cert.PublicKeyAlgorithm, ca.Cert.Subject.CommonName)
	}
	if ca.Key.Curve != elliptic.P256() {
		t.Fatal("the CA key is not P-256")
	}
	if got := ca.Cert.NotAfter.Sub(t0); got < 9*365*24*time.Hour {
		t.Fatalf("the CA is valid for %s only", got)
	}
	for f, want := range map[string]os.FileMode{CAKeyFile: 0o600, CACertFile: 0o644} {
		fi, err := os.Stat(filepath.Join(root, f))
		if err != nil || fi.Mode().Perm() != want {
			t.Fatalf("%s: %v mode %v, want %v", f, err, fi.Mode().Perm(), want)
		}
	}
	fi, _ := os.Stat(filepath.Join(root, "/etc/dmz/ha"))
	if fi.Mode().Perm() != 0o750 {
		t.Fatalf("the HA key directory is %v (R-SEC-41: 0750)", fi.Mode().Perm())
	}
	again, created, err := Ensure(root, "other", t0.Add(time.Hour))
	if err != nil || created || again.Fingerprint() != ca.Fingerprint() {
		t.Fatalf("a second Ensure must keep the CA: %v created=%v", err, created)
	}
	// a broken CA is never replaced
	_ = os.WriteFile(filepath.Join(root, CAKeyFile), []byte("junk"), 0o600)
	if _, _, err := Ensure(root, "fw-a", t0); err == nil || !strings.Contains(err.Error(), "not replaced") {
		t.Fatalf("a broken CA: %v", err)
	}
}

func TestNodeCert_RAPI19_NamesValidityAndTheNodesOwnKey(t *testing.T) {
	root := t.TempDir()
	ca, _, _ := Ensure(root, "fw", t0)
	crt, key := filepath.Join(root, "api.crt"), filepath.Join(root, "api.key")
	// an existing key (the node's own, R-SEC-47) is kept
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kb, _ := x509.MarshalECPrivateKey(k)
	_ = os.WriteFile(key, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o600)
	want := names("10.0.0.2", "10.0.0.1", "fd00:1::2")
	why, err := EnsureNodeCert(crt, key, ca, want, t0)
	if err != nil || why == "" {
		t.Fatalf("EnsureNodeCert: %q %v", why, err)
	}
	b, _ := os.ReadFile(crt)
	cert, err := parseCert(b)
	if err != nil {
		t.Fatal(err)
	}
	if pub := cert.PublicKey.(*ecdsa.PublicKey); !pub.Equal(&k.PublicKey) {
		t.Fatal("the certificate is not for the node's own key")
	}
	if err := cert.CheckSignatureFrom(ca.Cert); err != nil {
		t.Fatalf("not signed by the pair CA: %v", err)
	}
	if d := cert.NotAfter.Sub(t0); d < 365*24*time.Hour || d > 398*24*time.Hour {
		t.Fatalf("validity %s, want about 13 months", d)
	}
	got := Names{DNS: cert.DNSNames}
	for _, ip := range cert.IPAddresses {
		a, _ := netip.AddrFromSlice(ip)
		got.IPs = append(got.IPs, a.Unmap())
	}
	if g, w := got.norm(), want; len(g.IPs) != len(w.IPs) || len(g.DNS) != len(w.DNS) {
		t.Fatalf("names %v, want %v", g, w)
	}
	if cert.IsCA || len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("a node certificate is a server certificate, never a CA")
	}
	// a second run with the same names changes nothing; fewer names change nothing either (a rollback does not churn it)
	if why, err := EnsureNodeCert(crt, key, ca, want, t0.Add(24*time.Hour)); err != nil || why != "" {
		t.Fatalf("second run: %q %v", why, err)
	}
	if why, err := EnsureNodeCert(crt, key, ca, names("10.0.0.2"), t0.Add(24*time.Hour)); err != nil || why != "" {
		t.Fatalf("fewer names: %q %v", why, err)
	}
}

func TestNodeCert_RAPI20_RenewedBeforeExpiryAndOnNewNames(t *testing.T) {
	root := t.TempDir()
	ca, _, _ := Ensure(root, "fw", t0)
	crt, key := filepath.Join(root, "api.crt"), filepath.Join(root, "api.key")
	if _, err := EnsureNodeCert(crt, key, ca, names("10.0.0.2"), t0); err != nil {
		t.Fatal(err)
	}
	first, _ := os.ReadFile(crt)
	keyBefore, _ := os.ReadFile(key)
	cases := []struct {
		name string
		at   time.Time
		want Names
		why  string
	}{
		{"well before expiry", t0.Add(300 * 24 * time.Hour), names("10.0.0.2"), ""},
		{"inside the renewal window", t0.Add(370 * 24 * time.Hour), names("10.0.0.2"), "expires in"},
		{"a new overlay address", t0, names("10.0.0.2", "fdaa::1:0:1"), "does not name fdaa::1:0:1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.WriteFile(crt, first, 0o644)
			why, err := EnsureNodeCert(crt, key, ca, tc.want, tc.at)
			if err != nil || !strings.HasPrefix(why, tc.why) || (tc.why == "") != (why == "") {
				t.Fatalf("why %q err %v, want %q", why, err, tc.why)
			}
			if k, _ := os.ReadFile(key); string(k) != string(keyBefore) {
				t.Fatal("a renewal replaced the node's key")
			}
			if tc.why != "" {
				b, _ := os.ReadFile(crt)
				c, _ := parseCert(b)
				if c.NotAfter.Sub(tc.at) < 365*24*time.Hour {
					t.Fatal("the renewed certificate is not valid for another year")
				}
			}
		})
	}
	// a self-signed certificate of before the CA is replaced
	other, _ := New("other", t0)
	_ = os.WriteFile(crt, first, 0o644)
	if why := Check(first, other, names("10.0.0.2"), t0); why != "not signed by the pair CA" {
		t.Fatalf("another CA: %q", why)
	}
}

// peerCert issues a certificate for host from ca at now.
func peerCert(t *testing.T, ca *CA, host string, now time.Time) []byte {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := ca.Issue(&k.PublicKey, names(host), now)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestVerifyPeer_RAPI21_CAAndNameElseThePin(t *testing.T) {
	ca, _ := New("pair", t0)
	other, _ := New("other", t0)
	good := peerCert(t, ca, "fd12::2", t0)
	foreign := peerCert(t, other, "fd12::2", t0)
	wrongName := peerCert(t, ca, "fd12::9", t0)
	expired := peerCert(t, ca, "fd12::2", t0.Add(-2*NodeValidity))
	pinOf := func(der []byte) string { s := sha256.Sum256(der); return hex.EncodeToString(s[:]) }
	cases := []struct {
		name string
		raw  []byte
		pin  string
		pool bool
		ok   bool
	}{
		{"the pair CA and the dialled address", good, "", true, true},
		{"another CA", foreign, "", true, false},
		{"a name that is not the dialled address", wrongName, "", true, false},
		{"expired", expired, "", true, false},
		{"no CA here: the pin (upgrade window)", good, pinOf(good), false, true},
		{"the CA refuses, the pin of a self-signed peer accepts (upgrade window)", foreign, pinOf(foreign), true, true},
		{"no CA, no matching pin", good, pinOf(foreign), false, false},
		{"no CA, no pin", good, "", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var pool *x509.CertPool
			if tc.pool {
				pool = ca.Pool()
			}
			err := VerifyPeer([][]byte{tc.raw}, tc.pin, pool, "fd12::2", t0.Add(time.Hour))
			if (err == nil) != tc.ok {
				t.Fatalf("err %v, want ok=%v", err, tc.ok)
			}
		})
	}
}

func TestNodeNames_RAPI19_OwnSharedOverlayNeverWAN(t *testing.T) {
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Skip(err)
	}
	v, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(v)
	if err != nil {
		t.Fatal(err)
	}
	n := NodeNames(m)
	has := map[string]bool{}
	for _, a := range n.IPs {
		has[a.String()] = true
	}
	for _, d := range n.DNS {
		has[d] = true
	}
	if m.Lans[0].Addr != nil && !has[m.Lans[0].Addr.Addr.String()] {
		t.Errorf("the node's own LAN address %s is missing: %v", m.Lans[0].Addr.Addr, n)
	}
	if m.Ha != nil && !has[m.Ha.VipLan.Addr.String()] {
		t.Errorf("the LAN VIP %s is missing: %v", m.Ha.VipLan.Addr, n)
	}
	if m.Hostname != "" && !has[m.Hostname] {
		t.Errorf("the host name %s is missing", m.Hostname)
	}
	for _, w := range m.WanAddresses() {
		if has[w.String()] {
			t.Errorf("a WAN address %s is named (R-API-8)", w)
		}
	}
	if m.Ha != nil && m.Ha.VipWan != nil && has[m.Ha.VipWan.Addr.String()] {
		t.Errorf("the WAN VIP is named")
	}
}
