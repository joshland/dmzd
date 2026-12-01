// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/pairca"
)

// TestExchange_RAPI18_PairCACarriedSealedNeverANodeKey: the primary's Prepare makes the pair CA and seals it to the pinned secondary, whose Prepare
// writes it (key 0600) and has its own certificate issued; each node keeps its own API key (R-SEC-47); the pins sent are the CA-issued certificates,
// which name the overlay addresses the node gets (R-API-19); a second run issues nothing (R-CLI-86); another CA on the secondary, or a CA sealed by a
// node that is not the pinned peer, is refused.
func TestExchange_RAPI18_PairCACarriedSealedNeverANodeKey(t *testing.T) {
	a, b := pairedBoxes(t)
	ctx := context.Background()
	po, err := a.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-b", Paths: []string{"lan"}, Names: []string{"fd00:aa::1"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(po.CA) == 0 || !po.CACreated || len(po.CAFingerprint) != 64 || po.CertIssued == "" {
		t.Fatalf("the primary's offer: CA %d bytes, created %v, fp %q, issued %q", len(po.CA), po.CACreated, po.CAFingerprint, po.CertIssued)
	}
	if bytes.Contains(po.CA, []byte("PRIVATE KEY")) {
		t.Fatal("the CA key travels in the clear")
	}
	so, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-a", Paths: []string{"lan"}, Names: []string{"fd00:aa::2"}, CA: po.CA})
	if err != nil {
		t.Fatal(err)
	}
	if so.CAFingerprint != po.CAFingerprint || !so.CACreated || len(so.CA) != 0 {
		t.Fatalf("the secondary's offer: fp %q created %v CA %d bytes", so.CAFingerprint, so.CACreated, len(so.CA))
	}
	fi, err := os.Stat(filepath.Join(b.root, pairca.CAKeyFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("the CA key on the secondary: %v", err)
	}
	ca, err := pairca.Load(b.root)
	if err != nil {
		t.Fatal(err)
	}
	for _, x := range []struct {
		bx   *box
		pin  string
		name string
	}{{a, po.Public.CertSHA256, "fd00:aa::1"}, {b, so.Public.CertSHA256, "fd00:aa::2"}} {
		raw, _ := os.ReadFile(filepath.Join(x.bx.root, CertFile))
		blk, _ := pem.Decode(raw)
		if blk == nil {
			t.Fatal("no certificate written")
		}
		cert, err := x509.ParseCertificate(blk.Bytes)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: x.name, CurrentTime: x.bx.now}); err != nil {
			t.Errorf("%s's certificate does not verify by the CA for %s: %v", x.bx.root, x.name, err)
		}
		if sum := sha256.Sum256(cert.Raw); hex.EncodeToString(sum[:]) != x.pin {
			t.Errorf("the pin sent is not the CA-issued certificate's")
		}
	}
	ka, _ := os.ReadFile(filepath.Join(a.root, KeyFile))
	kb, _ := os.ReadFile(filepath.Join(b.root, KeyFile))
	if len(ka) == 0 || bytes.Equal(ka, kb) {
		t.Fatal("the nodes share an API key (R-SEC-47: per node)")
	}
	// a second run: nothing is made, nothing is issued (R-CLI-86)
	po2, err := a.local().Prepare(ctx, PrepareReq{Nonce: "n2", PeerName: "fw-b", Paths: []string{"lan"}, Names: []string{"fd00:aa::1"}, Keep: po.Public.TokenHash})
	if err != nil || po2.CACreated || po2.CertIssued != "" {
		t.Fatalf("second run on the primary: %v created %v issued %q", err, po2.CACreated, po2.CertIssued)
	}
	so2, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n2", PeerName: "fw-a", Paths: []string{"lan"}, Names: []string{"fd00:aa::2"}, CA: po2.CA, Keep: so.Public.TokenHash})
	if err != nil || so2.CACreated || so2.CertIssued != "" {
		t.Fatalf("second run on the secondary: %v created %v issued %q", err, so2.CACreated, so2.CertIssued)
	}
	// another CA on the secondary is not replaced
	c := newBox(t, "primary", "fw-c", keyA, pubA)
	c.pin(t, b)
	b.pin(t, c)
	co, err := c.local().Prepare(ctx, PrepareReq{Nonce: "n3", PeerName: "fw-b", Paths: []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n3", PeerName: "fw-c", Paths: []string{"lan"}, CA: co.CA}); err == nil || !strings.Contains(err.Error(), "another pair CA") {
		t.Fatalf("another CA on the secondary: %v", err)
	}
	// a CA sealed by a node that is not the pinned peer is refused
	b.pin(t, a)
	if _, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n3", PeerName: "fw-a", Paths: []string{"lan"}, CA: co.CA}); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("a CA from a node that is not the pinned peer: %v", err)
	}
}

// TestCAShow_RAPI22_PublicCertificateOnly: `dmzctl ha ca show` prints the CA certificate and never its key; without a CA it says how to make one;
// `ha ca status` says whether this node's API certificate is the CA's.
func TestCAShow_RAPI22_PublicCertificateOnly(t *testing.T) {
	a := newBox(t, "primary", "fw-a", keyA, pubA)
	run := func(args ...string) (int, string) {
		a.out.Reset()
		rc := cli.Execute(a.ctx(), &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{CASpec()}}}}, append([]string{"ha", "ca"}, args...))
		return rc, a.out.String()
	}
	if rc, out := run("show"); rc == 0 || !strings.Contains(out, "ha peer setup") {
		t.Fatalf("no CA: rc %d %q", rc, out)
	}
	if _, err := ensureSelfSigned(a); err != nil {
		t.Fatal(err)
	}
	if rc, out := run("status"); rc != 0 || !strings.Contains(out, "self-signed") {
		t.Fatalf("status without a CA: rc %d %q", rc, out)
	}
	ca, _, err := pairca.Ensure(a.root, "fw-a", a.now)
	if err != nil {
		t.Fatal(err)
	}
	rc, out := run("show")
	if rc != 0 || strings.TrimSpace(out) != strings.TrimSpace(string(ca.CertPEM)) || strings.Contains(out, "PRIVATE") {
		t.Fatalf("show: rc %d %q", rc, out)
	}
	if _, err := pairca.EnsureNodeCert(filepath.Join(a.root, CertFile), filepath.Join(a.root, KeyFile), ca, pairca.Names{DNS: []string{"fw-a"}}, a.now); err != nil {
		t.Fatal(err)
	}
	if rc, out := run("status"); rc != 0 || !strings.Contains(out, "issued by the pair CA") || !strings.Contains(out, ca.Fingerprint()) {
		t.Fatalf("status: rc %d %q", rc, out)
	}
}

// TestExchange_RAPI19_NewPrefixReissuesBeforeTheChecks: a pair linked once (certificates from the CA naming the old overlay addresses), undone, then
// set up again with another prefix (the bed's V20): each node's Prepare issues its certificate anew for the overlay address it is about to get, before
// any apply or overlay check, with the node's key kept.
func TestExchange_RAPI19_NewPrefixReissuesBeforeTheChecks(t *testing.T) {
	a, b := pairedBoxes(t)
	ctx := context.Background()
	po, err := a.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-b", Paths: []string{"lan"}, Names: []string{"fdbd:adff:82f9::1"}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n1", PeerName: "fw-a", Paths: []string{"lan"}, Names: []string{"fdbd:adff:82f9::2"}, CA: po.CA}); err != nil {
		t.Fatal(err)
	}
	keyB, _ := os.ReadFile(filepath.Join(b.root, KeyFile))
	po2, err := a.local().Prepare(ctx, PrepareReq{Nonce: "n2", PeerName: "fw-b", Paths: []string{"lan"}, Names: []string{"fd5a:1c2d:3e4f::1"}, Keep: po.Public.TokenHash})
	if err != nil {
		t.Fatal(err)
	}
	so2, err := b.local().Prepare(ctx, PrepareReq{Nonce: "n2", PeerName: "fw-a", Paths: []string{"lan"}, Names: []string{"fd5a:1c2d:3e4f::2"}, CA: po2.CA})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(po2.CertIssued, "fd5a:1c2d:3e4f::1") || !strings.Contains(so2.CertIssued, "fd5a:1c2d:3e4f::2") {
		t.Fatalf("issued: %q, %q", po2.CertIssued, so2.CertIssued)
	}
	raw, _ := os.ReadFile(filepath.Join(b.root, CertFile))
	blk, _ := pem.Decode(raw)
	cert, _ := x509.ParseCertificate(blk.Bytes)
	ca, _ := pairca.Load(b.root)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: ca.Pool(), DNSName: "fd5a:1c2d:3e4f::2", CurrentTime: b.now}); err != nil {
		t.Fatalf("the secondary's certificate does not name its new overlay address: %v", err)
	}
	if k, _ := os.ReadFile(filepath.Join(b.root, KeyFile)); !bytes.Equal(k, keyB) {
		t.Fatal("the node's key was replaced")
	}
}

// ensureSelfSigned gives x the self-signed API certificate of before the pair CA (R-API-3).
func ensureSelfSigned(x *box) (tls.Certificate, error) {
	return api.EnsureCert(filepath.Join(x.root, CertFile), filepath.Join(x.root, KeyFile), net.ParseIP("10.0.0.1"))
}

// TestMigrate_RAPI18_ExistingPairMovesToTheCA: a pair linked before the CA (each node's self-signed certificate, pinned) gets the CA from the next
// `ha peer setup`: both certificates are issued by it with the nodes' existing keys, and the pins sent are the new certificates.
func TestMigrate_RAPI18_ExistingPairMovesToTheCA(t *testing.T) {
	a, b := pairedBoxes(t)
	ctx := context.Background()
	for _, x := range []*box{a, b} { // the self-signed certificates of before (R-API-3)
		if _, err := os.Stat(filepath.Join(x.root, pairca.CACertFile)); err == nil {
			t.Fatal("a CA before the run")
		}
	}
	old := map[*box][]byte{}
	for _, x := range []*box{a, b} {
		if err := os.MkdirAll(filepath.Join(x.root, "etc/dmz"), 0o755); err != nil {
			t.Fatal(err)
		}
		if _, err := ensureSelfSigned(x); err != nil {
			t.Fatal(err)
		}
		old[x], _ = os.ReadFile(filepath.Join(x.root, KeyFile))
	}
	po, err := a.local().Prepare(ctx, PrepareReq{Nonce: "m", PeerName: "fw-b", Paths: []string{"lan"}})
	if err != nil {
		t.Fatal(err)
	}
	so, err := b.local().Prepare(ctx, PrepareReq{Nonce: "m", PeerName: "fw-a", Paths: []string{"lan"}, CA: po.CA})
	if err != nil {
		t.Fatal(err)
	}
	if po.CertIssued != "not signed by the pair CA" || so.CertIssued != "not signed by the pair CA" {
		t.Fatalf("issued: %q, %q", po.CertIssued, so.CertIssued)
	}
	for _, x := range []*box{a, b} {
		if k, _ := os.ReadFile(filepath.Join(x.root, KeyFile)); !bytes.Equal(k, old[x]) {
			t.Fatal("the migration replaced a node's API key")
		}
	}
}
