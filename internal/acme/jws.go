// SPDX-License-Identifier: GPL-2.0-only

package acme

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// jwk is the public key of an ES256 account key (RFC 7517).
type jwk struct {
	Crv string `json:"crv"`
	Kty string `json:"kty"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

func pad32(b []byte) []byte {
	out := make([]byte, 32)
	copy(out[32-len(b):], b)
	return out
}

func jwkOf(pub *ecdsa.PublicKey) jwk {
	raw, err := pub.Bytes() // 0x04, X (32 bytes), Y (32 bytes): the coordinates without the deprecated fields
	if err != nil || len(raw) != 65 {
		return jwk{Crv: "P-256", Kty: "EC"} // not a P-256 key: the server refuses the empty coordinates
	}
	return jwk{Crv: "P-256", Kty: "EC", X: b64(raw[1:33]), Y: b64(raw[33:])}
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint of the account key, base64url (R-ACME-3).
func Thumbprint(pub *ecdsa.PublicKey) string {
	// the members in lexical order, no white space: crv, kty, x, y
	j := jwkOf(pub)
	s := fmt.Sprintf(`{"crv":%q,"kty":%q,"x":%q,"y":%q}`, j.Crv, j.Kty, j.X, j.Y)
	h := sha256.Sum256([]byte(s))
	return b64(h[:])
}

// KeyAuthorization is the value the http-01 responder serves for a token (RFC 8555 section 8.1, R-ACME-3).
func KeyAuthorization(token string, pub *ecdsa.PublicKey) string {
	return token + "." + Thumbprint(pub)
}

// signJWS builds the flattened JWS of RFC 8555 section 6.2. kid empty means the account is not yet known and the public key is embedded.
// A nil payload is a POST-as-GET (an empty payload string).
func signJWS(key *ecdsa.PrivateKey, kid, nonce, url string, payload any) ([]byte, error) {
	prot := map[string]any{"alg": "ES256", "nonce": nonce, "url": url}
	if kid != "" {
		prot["kid"] = kid
	} else {
		prot["jwk"] = jwkOf(&key.PublicKey)
	}
	pb, err := json.Marshal(prot)
	if err != nil {
		return nil, err
	}
	pl := ""
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		pl = b64(raw)
	}
	h := sha256.Sum256([]byte(b64(pb) + "." + pl))
	r, s, err := ecdsa.Sign(rand.Reader, key, h[:])
	if err != nil {
		return nil, err
	}
	sig := append(pad32(r.Bytes()), pad32(s.Bytes())...)
	return json.Marshal(map[string]string{"protected": b64(pb), "payload": pl, "signature": b64(sig)})
}

func newAccountKey() (*ecdsa.PrivateKey, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}
