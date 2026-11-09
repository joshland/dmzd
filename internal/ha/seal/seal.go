// SPDX-License-Identifier: GPL-2.0-only

// Package seal (R-HA-24) seals a secret to the paired node (Q-HA-13, option B): the keys and passwords the two nodes of an HA pair share travel as a blob that only the node
// they are meant for can open, and that only the node it names as the sender can have made. The identities are the nodes' own X25519 pair keys, the ones approved
// when the nodes were paired (internal/ha/pairing, WireGuard's key form), so the pairing is the one trust root.
//
// Construction (standard library only): the sender takes a fresh ephemeral X25519 key and derives the AEAD key from two Diffie-Hellman results, ephemeral-to-recipient
// (nobody but the recipient can recompute it) and sender-static-to-recipient-static (nobody but the sender and the recipient can compute it), through HKDF-SHA256 over
// both public keys and the ephemeral key; the payload is sealed with AES-256-GCM, the header and the caller's context as additional data. Opening fails unless the
// recipient's private key matches and the sender's static key is the one expected (the pin), so a blob made with any other key is refused whatever it claims in its header.
//
// Limits (stated, not hidden): there is no forward secrecy against the recipient's private key (the recipient holds the plaintext anyway), and a stolen recipient key lets an
// attacker forge blobs to that recipient (key-compromise impersonation). Replay is the caller's to bound: put an issue time in the payload and check it.
package seal

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
)

// Version is the first byte of every blob.
const Version = 1

const (
	keyLen   = 32
	nonceLen = 12
	header   = 1 + keyLen + keyLen // version, sender public key, ephemeral public key
	info     = "dmzd ha seal v1"
)

// ErrNotFromPeer is returned when the blob names a sender other than the one expected: it is not from the paired node.
var ErrNotFromPeer = errors.New("the sealed blob is not from the paired node")

// ErrCannotOpen is returned when the blob does not open: a wrong recipient key, a changed byte, or a different context. It says no more, so it cannot be used as an oracle.
var ErrCannotOpen = errors.New("the sealed blob cannot be opened (wrong key, altered, or another context)")

func pub(b64 string) (*ecdh.PublicKey, []byte, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != keyLen {
		return nil, nil, errors.New("not a 32-byte base64 public key")
	}
	k, err := ecdh.X25519().NewPublicKey(raw)
	return k, raw, err
}

func priv(b64 string) (*ecdh.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil || len(raw) != keyLen {
		return nil, errors.New("not a 32-byte base64 private key")
	}
	return ecdh.X25519().NewPrivateKey(raw)
}

// derive makes the AEAD key from the two shared secrets and the three public keys.
func derive(eph, stat []byte, senderPub, ephPub, recipientPub []byte) ([]byte, error) {
	secret := append(append([]byte{}, eph...), stat...)
	salt := bytes.Join([][]byte{senderPub, ephPub, recipientPub}, nil)
	return hkdf.Key(sha256.New, secret, salt, info, keyLen)
}

func aad(version byte, senderPub, ephPub, recipientPub, context []byte) []byte {
	return bytes.Join([][]byte{{version}, senderPub, ephPub, recipientPub, context}, nil)
}

// Seal seals plaintext from the sender (its base64 private key) to the recipient (its base64 public key). context names what is sealed ("dmzd/keys/tunnels/v1"): the
// opener must give the same one.
func Seal(senderPriv, recipientPub string, plaintext, context []byte) ([]byte, error) {
	sk, err := priv(senderPriv)
	if err != nil {
		return nil, fmt.Errorf("sender key: %w", err)
	}
	rk, rraw, err := pub(recipientPub)
	if err != nil {
		return nil, fmt.Errorf("recipient key: %w", err)
	}
	eph, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	ss1, err := eph.ECDH(rk)
	if err != nil {
		return nil, err
	}
	ss2, err := sk.ECDH(rk)
	if err != nil {
		return nil, err
	}
	sPub, ePub := sk.PublicKey().Bytes(), eph.PublicKey().Bytes()
	key, err := derive(ss1, ss2, sPub, ePub, rraw)
	if err != nil {
		return nil, err
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, nonceLen)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	out := bytes.Join([][]byte{{Version}, sPub, ePub, nonce}, nil)
	return gcm.Seal(out, nonce, plaintext, aad(Version, sPub, ePub, rraw, context)), nil
}

// Open opens a blob with the recipient's base64 private key. expectedSenderPub is the sender's public key as the pin holds it: a blob that names any other sender is refused
// (ErrNotFromPeer) before anything is derived.
func Open(recipientPriv, expectedSenderPub string, blob, context []byte) ([]byte, error) {
	rk, err := priv(recipientPriv)
	if err != nil {
		return nil, fmt.Errorf("recipient key: %w", err)
	}
	_, want, err := pub(expectedSenderPub)
	if err != nil {
		return nil, fmt.Errorf("expected sender key: %w", err)
	}
	if len(blob) < header+nonceLen+16 || blob[0] != Version {
		return nil, ErrCannotOpen
	}
	sPub, ePub := blob[1:1+keyLen], blob[1+keyLen:header]
	if subtle.ConstantTimeCompare(sPub, want) != 1 {
		return nil, ErrNotFromPeer
	}
	sk, err := ecdh.X25519().NewPublicKey(sPub)
	if err != nil {
		return nil, ErrCannotOpen
	}
	ek, err := ecdh.X25519().NewPublicKey(ePub)
	if err != nil {
		return nil, ErrCannotOpen
	}
	ss1, err := rk.ECDH(ek)
	if err != nil {
		return nil, ErrCannotOpen
	}
	ss2, err := rk.ECDH(sk)
	if err != nil {
		return nil, ErrCannotOpen
	}
	rPub := rk.PublicKey().Bytes()
	key, err := derive(ss1, ss2, sPub, ePub, rPub)
	if err != nil {
		return nil, ErrCannotOpen
	}
	blk, err := aes.NewCipher(key)
	if err != nil {
		return nil, ErrCannotOpen
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return nil, ErrCannotOpen
	}
	nonce, ct := blob[header:header+nonceLen], blob[header+nonceLen:]
	pt, err := gcm.Open(nil, nonce, ct, aad(blob[0], sPub, ePub, rPub, context))
	if err != nil {
		return nil, ErrCannotOpen
	}
	return pt, nil
}
