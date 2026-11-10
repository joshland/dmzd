// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"sort"
)

// The pairing protocol, version 2 (Q-HA-20, option A; R-SW-38): commit, then reveal. The six-digit code of version 1 was SHA-256 over the two public keys
// alone, so an on-path attacker holding the sync key could grind about 2^20 keys until the code it showed to one node equalled the code it showed to the
// other. Now each node first sends a commitment H(pub, nonce) and reveals pub and nonce only after it holds the other's commitment; the code is derived from
// both keys and both nonces. An attacker has to commit before it sees the honest nonce, so the code it needs is unknown when it fixes its key: one guess in
// 10^6 per attempt. Version 1 nodes (no commitment) cannot pair with version 2 nodes; there is no fallback.

// PairVersion is the pairing protocol version. 1 was the plain key exchange; 2 is commit then reveal.
const PairVersion = 2

// NonceLen is the length of a pairing nonce in bytes.
const NonceLen = 32

// CommitLabel and CodeLabelV2 domain-separate the commitment and the version 2 code from every other hash. CodeLabelV2 differs from CodeLabel on purpose:
// a version 1 code can never equal a version 2 code by construction.
const (
	CommitLabel = "dmzd-ha-pair-commit\n"
	CodeLabelV2 = "dmzd-ha-pair-code-2\n"
)

// Share is one node's contribution to a pairing: its public key and its nonce.
type Share struct {
	Pub   string // base64 X25519 public key
	Nonce []byte // NonceLen random bytes
}

// Valid reports whether the share has a 32-byte key and a NonceLen nonce.
func (s Share) Valid() bool { return ValidPublicKey(s.Pub) && len(s.Nonce) == NonceLen }

// NewNonce reads a fresh nonce from r (crypto/rand.Reader in production).
func NewNonce(r io.Reader) ([]byte, error) {
	n := make([]byte, NonceLen)
	if _, err := io.ReadFull(r, n); err != nil {
		return nil, err
	}
	return n, nil
}

// Commit is the commitment to a share: lower-case hex of SHA-256(CommitLabel + pub + "\n" + hex(nonce)). Invalid input gives "".
func Commit(s Share) string {
	if !s.Valid() {
		return ""
	}
	h := sha256.Sum256([]byte(CommitLabel + s.Pub + "\n" + hex.EncodeToString(s.Nonce)))
	return hex.EncodeToString(h[:])
}

// VerifyReveal reports whether the revealed share is the one the commitment was made to (compared in constant time).
func VerifyReveal(commit string, s Share) bool {
	want := Commit(s)
	return want != "" && subtle.ConstantTimeCompare([]byte(want), []byte(commit)) == 1
}

// Code is the six-digit confirmation code of two shares, shown as "123 456". Both nodes compute the same code because the shares are put in sorted order
// (by key, then by nonce) first: SHA-256(CodeLabelV2 + k1 + "\n" + hex(n1) + "\n" + k2 + "\n" + hex(n2)), the first four bytes big-endian modulo 10^6.
// Invalid input gives "".
func Code(a, b Share) string {
	if !a.Valid() || !b.Valid() {
		return ""
	}
	s := []Share{a, b}
	key := func(x Share) string { return x.Pub + "\n" + hex.EncodeToString(x.Nonce) }
	sort.Slice(s, func(i, j int) bool { return key(s[i]) < key(s[j]) })
	h := sha256.Sum256([]byte(CodeLabelV2 + key(s[0]) + "\n" + key(s[1])))
	n := binary.BigEndian.Uint32(h[:4]) % 1000000
	return fmt.Sprintf("%03d %03d", n/1000, n%1000)
}

// ValidCommit reports whether s has the form of a commitment: 64 lower-case hex digits.
func ValidCommit(s string) bool {
	b, err := hex.DecodeString(s)
	return err == nil && len(b) == sha256.Size && s == hex.EncodeToString(b)
}
