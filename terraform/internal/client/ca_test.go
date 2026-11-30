// SPDX-License-Identifier: GPL-2.0-only

package client

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// TestNewWithCA_RAPI22_PairCAInsteadOfThePin: with ca_file (the pair CA of an HA pair) a certificate it issued for the endpoint's host is accepted and
// cert_sha256 may be left out; another CA is refused unless the pin matches; without both the provider refuses to start.
func TestNewWithCA_RAPI22_PairCAInsteadOfThePin(t *testing.T) {
	ts, _ := fakeBox(t)
	pemOf := func(s *httptest.Server) []byte {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: s.Certificate().Raw})
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "another CA"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	otherCA := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	ctx := context.Background()
	c, err := NewWithCA(ts.URL, "secret", "", pemOf(ts))
	if err != nil {
		t.Fatal(err)
	}
	if v, err := c.Version(ctx); err != nil || v != "9.9.9" {
		t.Fatalf("the pair CA: %q %v", v, err)
	}
	c, err = NewWithCA(ts.URL, "secret", "", otherCA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Version(ctx); err == nil || !strings.Contains(err.Error(), "pair CA") {
		t.Fatalf("another CA: %v", err)
	}
	if _, err := NewWithCA(ts.URL, "secret", "", nil); err == nil || !strings.Contains(err.Error(), "cert_sha256 is required") {
		t.Fatalf("neither pin nor CA: %v", err)
	}
	if _, err := NewWithCA(ts.URL, "secret", "", []byte("junk")); err == nil {
		t.Fatal("a ca_file without a certificate was accepted")
	}
}
