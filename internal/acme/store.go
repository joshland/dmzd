// SPDX-License-Identifier: GPL-2.0-only

package acme

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// RenewBefore is how long before the end a certificate is renewed (R-ACME-7).
const RenewBefore = 30 * 24 * time.Hour

// RenewAt is the moment renewal starts for a certificate that ends at notAfter.
func RenewAt(notAfter time.Time) time.Time { return notAfter.Add(-RenewBefore) }

// NeedsRenewal is true when leaf is missing, expired, within RenewBefore of its end, or lacks one of names (R-ACME-7). Pure: now is a parameter.
func NeedsRenewal(leaf *x509.Certificate, names []string, now time.Time) bool {
	if leaf == nil || !now.Before(RenewAt(leaf.NotAfter)) {
		return true
	}
	have := map[string]bool{}
	for _, n := range leaf.DNSNames {
		have[n] = true
	}
	for _, n := range names {
		if !have[n] {
			return true
		}
	}
	return false
}

// Store keeps the account key and the certificates under Dir (paths.AcmeDir): account.key (0600), and per name <name>/fullchain.pem (0644) and
// <name>/privkey.pem (0600). Every write is atomic (R-ACME-6).
type Store struct{ Dir string }

func (s Store) accountPath() string { return filepath.Join(s.Dir, "account.key") }

func writeAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(path), ".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(mode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// AccountKey returns the account key, making and saving it the first time. A file that is there but unreadable is an error, never replaced.
func (s Store) AccountKey() (*ecdsa.PrivateKey, error) {
	b, err := os.ReadFile(s.accountPath())
	if errors.Is(err, os.ErrNotExist) {
		k, err := newAccountKey()
		if err != nil {
			return nil, err
		}
		der, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return nil, err
		}
		return k, writeAtomic(s.accountPath(), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600)
	}
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("acme: %s is not PEM", s.accountPath())
	}
	return x509.ParseECPrivateKey(blk.Bytes)
}

func (s Store) certDir(name string) (string, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." {
		return "", fmt.Errorf("acme: %q is not a usable name", name)
	}
	return filepath.Join(s.Dir, name), nil
}

// SaveCert writes the chain and the key of name. The key goes first, so a reader that sees the new chain finds its key.
func (s Store) SaveCert(name string, chainPEM, keyPEM []byte) error {
	d, err := s.certDir(name)
	if err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(d, "privkey.pem"), keyPEM, 0o600); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(d, "fullchain.pem"), chainPEM, 0o644)
}

// LoadLeaf reads the first certificate of name's chain; os.ErrNotExist when there is none.
func (s Store) LoadLeaf(name string) (*x509.Certificate, error) {
	d, err := s.certDir(name)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(filepath.Join(d, "fullchain.pem"))
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(b)
	if blk == nil {
		return nil, fmt.Errorf("acme: %s has no certificate", name)
	}
	return x509.ParseCertificate(blk.Bytes)
}
