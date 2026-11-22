// SPDX-License-Identifier: GPL-2.0-only

package certpin

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

// R-CLI-74: the pin printed for Terraform is the form the provider compares (hex.EncodeToString of the SHA-256 of the DER certificate).
func TestFromFile_RCLI74_TheProvidersForm(t *testing.T) {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dmzd"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "api.crt")
	_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	got, err := FromFile(p)
	sum := sha256.Sum256(der)
	if err != nil || got != hex.EncodeToString(sum[:]) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(got) {
		t.Errorf("pin %q err %v", got, err)
	}
	_ = os.WriteFile(p, []byte("nope"), 0o600)
	if _, err := FromFile(p); err == nil {
		t.Error("a file without a certificate must fail")
	}
}
