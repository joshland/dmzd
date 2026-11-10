// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// The pair key and the pin (Q-HA-10, option B). Each node has a WireGuard-style X25519 key pair for the pair (private key 0600 under /var/lib/dmz/ha/).
// The link-local hello advertises the public key. `dmzctl ha pair` shows both fingerprints and a short code derived from both public keys; the admin
// confirms the same code on both consoles and the peer's public key is stored as the pin. Keys are base64 (the WireGuard text form, 44 characters).

// KeyLen is the length of an X25519 key in bytes.
const KeyLen = 32

// NewKey makes a private key from r (crypto/rand.Reader in production) and returns it and its public key, both base64.
func NewKey(r io.Reader) (priv, pub string, err error) {
	k, err := ecdh.X25519().GenerateKey(r)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(k.Bytes()), base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// PublicOf derives the public key of a base64 private key.
func PublicOf(priv string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(priv))
	if err != nil || len(b) != KeyLen {
		return "", errors.New("not a 32-byte base64 key")
	}
	k, err := ecdh.X25519().NewPrivateKey(b)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()), nil
}

// ValidPublicKey reports whether s is a base64 text of 32 bytes.
func ValidPublicKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	return err == nil && len(b) == KeyLen
}

// Fingerprint is the display form of a public key: "SHA256:" and the unpadded base64 of its SHA-256 (the SSH convention). An invalid key gives "".
func Fingerprint(pub string) string {
	b, err := base64.StdEncoding.DecodeString(pub)
	if err != nil || len(b) != KeyLen {
		return ""
	}
	h := sha256.Sum256(b)
	return "SHA256:" + base64.RawStdEncoding.EncodeToString(h[:])
}

// CodeLabel domain-separates the confirmation code from every other hash of a key.
const CodeLabel = "dmzd-ha-pair-code\n"

// Code is the six-digit confirmation code of two public keys, shown as "123 456". Both nodes compute the same code because the keys are put in sorted
// order first; a different key on either side (a wrong neighbour on the link) gives a different code. Invalid input gives "".
func Code(a, b string) string {
	if !ValidPublicKey(a) || !ValidPublicKey(b) {
		return ""
	}
	k := []string{a, b}
	sort.Strings(k)
	h := sha256.Sum256([]byte(CodeLabel + k[0] + "\n" + k[1]))
	n := binary.BigEndian.Uint32(h[:4]) % 1000000
	return fmt.Sprintf("%03d %03d", n/1000, n%1000)
}

// Pin is the stored decision: the peer's public key, when it was confirmed and how.
type Pin struct {
	Peer   string `json:"peer"`
	At     int64  `json:"at"`              // epoch seconds
	Source string `json:"source"`          // SourceConfirmed
	Code   string `json:"code,omitempty"`  // the code the admin confirmed
	Prev   string `json:"prev,omitempty"`  // the key this pin replaced (a re-pair)
	Local  string `json:"local,omitempty"` // this node's public key at the time
	LL     string `json:"ll,omitempty"`    // the peer's link-local address when pinned (the overlay's WireGuard endpoint, Q-HA-9); a re-pair refreshes it
}

// SourceConfirmed is a pin made by `dmzctl ha pair`.
const SourceConfirmed = "confirmed"

// SourceConfig is a pin written because the peer's key equals ha.peer_key of gateway.yml (nothing to compare: the config is the decision).
const SourceConfig = "config"

// PinState is what a hello's key says against the pin.
type PinState string

const (
	Unpinned PinState = "unpinned" // no pin: the hello carries no state, key-bearing state is refused (Q-HA-10)
	Pinned   PinState = "pinned"   // the peer's key equals the pin
	Mismatch PinState = "mismatch" // a key other than the pinned one: rejected and logged loudly
	Silent   PinState = "silent"   // pinned, but no key seen yet
)

// Check compares the pin with the key the peer advertises ("" = none seen yet).
func Check(pin, seen string) PinState {
	switch {
	case pin == "":
		return Unpinned
	case seen == "":
		return Silent
	case seen == pin:
		return Pinned
	}
	return Mismatch
}

// KeyBearingAllowed is the gate for state that carries keys (the overlay): only a pinned, matching peer (Q-HA-10).
func KeyBearingAllowed(pin, seen string) bool { return Check(pin, seen) == Pinned }

// EffectivePin is the pin in force: ha.peer_key of gateway.yml when set (the pre-seed and repair route, and it wins), else the stored pin's key.
func EffectivePin(cfgKey string, stored *Pin) string {
	if cfgKey != "" {
		return cfgKey
	}
	if stored != nil {
		return stored.Peer
	}
	return ""
}

// LoadPin reads the pin file; nil when it does not exist or is unusable.
func LoadPin(path string) *Pin {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var p Pin
	if json.Unmarshal(raw, &p) != nil || !ValidPublicKey(p.Peer) {
		return nil
	}
	return &p
}

// SavePin writes the pin file (0600, atomically).
func SavePin(path string, p Pin) error {
	raw, _ := json.MarshalIndent(p, "", "  ")
	return writeFile0600(path, append(raw, '\n'))
}

// LoadKey reads this node's private key and returns it with its public key; a missing file is os.ErrNotExist.
func LoadKey(path string) (priv, pub string, err error) {
	raw, err := secretfiles.Read(path, secretfiles.Policy{}) // R-SEC-16
	if err != nil {
		return "", "", err
	}
	priv = string(raw)
	pub, err = PublicOf(priv)
	if err != nil {
		return "", "", fmt.Errorf("%s: %v", path, err)
	}
	return priv, pub, nil
}

// LoadOrCreateKey reads the key or, when the file does not exist, makes one (0600) from r.
func LoadOrCreateKey(path string, r io.Reader) (priv, pub string, created bool, err error) {
	priv, pub, err = LoadKey(path)
	if err == nil {
		return priv, pub, false, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", "", false, err
	}
	if r == nil {
		r = rand.Reader
	}
	if priv, pub, err = NewKey(r); err != nil {
		return "", "", false, err
	}
	return priv, pub, true, writeFile0600(path, []byte(priv+"\n"))
}

func writeFile0600(path string, b []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
