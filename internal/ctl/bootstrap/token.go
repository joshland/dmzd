// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// TokenVersion is the version prefix of a pairing token (Q-CLI-13).
const TokenVersion = "dmzpair1"

// Token is what a pairing token carries: where the primary is, which SSH host key to trust, how long the token lives and a nonce that proves the secondary
// holds a token this primary issued. No secret is in it (Q-CLI-13).
type Token struct {
	Addr   string `json:"addr"`  // the primary's HA address
	FP     string `json:"fp"`    // SHA256:<base64> of its ed25519 SSH host key
	Expiry int64  `json:"exp"`   // unix seconds
	Nonce  string `json:"nonce"` // base64url, 16 random bytes
	Vrid   int64  `json:"vrid"`
	VIP    string `json:"vip"`             // the LAN VIP, as a cross-check of the two nodes' configs
	MID    string `json:"mid,omitempty"`   // salted hash of the primary's machine-id (Q-HA-9); absent in older tokens: the check is skipped
	Iface  string `json:"iface,omitempty"` // the primary's HA interface name (Q-HA-9)
}

func checksum(payload string) string {
	h := sha256.Sum256([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(h[:3])
}

// Encode is `dmzpair1.<base64url JSON>.<checksum>`; the checksum catches a token that was cut or retyped.
func (t Token) Encode() string {
	b, _ := json.Marshal(t)
	p := base64.RawURLEncoding.EncodeToString(b)
	return TokenVersion + "." + p + "." + checksum(p)
}

// ParseToken checks the shape, the version, the checksum and the expiry (Q-CLI-13).
func ParseToken(s string, now time.Time) (Token, error) {
	var t Token
	parts := strings.Split(strings.TrimSpace(s), ".")
	if len(parts) != 3 {
		return t, errors.New("the pairing token is malformed (it looks like dmzpair1.<text>.<text>)")
	}
	if parts[0] != TokenVersion {
		return t, fmt.Errorf("the pairing token has version %q, this dmzctl reads %q", parts[0], TokenVersion)
	}
	if subtle.ConstantTimeCompare([]byte(checksum(parts[1])), []byte(parts[2])) != 1 {
		return t, errors.New("the pairing token is altered or cut short (checksum mismatch): copy it again from the primary")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || json.Unmarshal(b, &t) != nil {
		return Token{}, errors.New("the pairing token is malformed")
	}
	if t.Addr == "" || t.FP == "" || t.Nonce == "" {
		return Token{}, errors.New("the pairing token is incomplete")
	}
	if !now.Before(time.Unix(t.Expiry, 0)) {
		return Token{}, fmt.Errorf("the pairing token expired at %s: run `dmzctl bootstrap --new-token` on the primary for another", time.Unix(t.Expiry, 0).UTC().Format(time.RFC3339))
	}
	return t, nil
}

// NewNonce is 16 random bytes, base64url.
func NewNonce() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Pairing is the primary's record of the token it issued (a file under /var/lib/dmz/bootstrap, mode 0600). Used is set when a secondary confirmed.
type Pairing struct {
	Token  string `json:"token"`
	Nonce  string `json:"nonce"`
	Expiry int64  `json:"exp"`
	Used   int64  `json:"used"`
}

// valid reports whether a secondary may still use it.
func (p Pairing) valid(now time.Time) bool { return p.Used == 0 && now.Before(time.Unix(p.Expiry, 0)) }

// Fingerprint is the SHA256:<unpadded base64> form of ssh-keygen -l, from the base64 key blob of a public key line.
func Fingerprint(blobB64 string) (string, error) {
	blob, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil || len(blob) == 0 {
		return "", errors.New("not a public key")
	}
	h := sha256.Sum256(blob)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(h[:]), "="), nil
}

// PubLine splits a `<type> <base64> [comment]` public key line (a known_hosts line has the host in front: use fields with offset 1).
func pubFields(line string, skip int) (typ, blob string, ok bool) {
	f := strings.Fields(line)
	if len(f) < skip+2 {
		return "", "", false
	}
	return f[skip], f[skip+1], true
}
