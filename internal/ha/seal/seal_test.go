// SPDX-License-Identifier: GPL-2.0-only

package seal

import (
	"bytes"
	"errors"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

func keypair(t *testing.T) (priv, pub string) {
	t.Helper()
	p, q, err := pairing.NewKey(newReader())
	if err != nil {
		t.Fatal(err)
	}
	return p, q
}

var ctx = []byte("dmzd/keys/tunnels/v1")

// Q-HA-13: what node A seals to node B opens on B, with A as the expected sender, and on nobody else.
func TestSeal_QHA13_RoundTrip(t *testing.T) {
	aPriv, aPub := keypair(t)
	bPriv, bPub := keypair(t)
	secret := []byte(`{"tunnels":[{"name":"s2s-a","private":"iDKv07H1+QnigsJ6qbNXlWzd1nz19/ciDHZsjbgYiUk="}]}`)
	blob, err := Seal(aPriv, bPub, secret, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, []byte("s2s-a")) || bytes.Contains(blob, []byte("iDKv07")) {
		t.Fatal("the blob holds the plaintext")
	}
	got, err := Open(bPriv, aPub, blob, ctx)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("B did not open it: %v %q", err, got)
	}
	cPriv, _ := keypair(t)
	if _, err := Open(cPriv, aPub, blob, ctx); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("a third node opened it, or failed another way: %v", err)
	}
	if again, _ := Seal(aPriv, bPub, secret, ctx); bytes.Equal(again, blob) {
		t.Fatal("two seals of the same secret are identical: the ephemeral key and nonce are not fresh")
	}
}

// Q-HA-13: a blob that names another sender than the pin is refused as such; a blob made with a different static key but claiming the pinned sender's key does not open.
func TestSeal_QHA13_OnlyTheNamedSenderCanHaveMadeIt(t *testing.T) {
	aPriv, aPub := keypair(t)
	mPriv, mPub := keypair(t) // an attacker with its own key pair
	bPriv, bPub := keypair(t)
	forged, err := Seal(mPriv, bPub, []byte("evil"), ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Open(bPriv, aPub, forged, ctx); !errors.Is(err, ErrNotFromPeer) {
		t.Fatalf("a blob from another sender: %v", err)
	}
	_ = mPub
	// the attacker rewrites the header to claim A as the sender: the derived key is the attacker's, so the AEAD refuses it
	blob := append([]byte{}, forged...)
	aRaw, _ := pairingPub(t, aPub)
	copy(blob[1:33], aRaw)
	if _, err := Open(bPriv, aPub, blob, ctx); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("a header that claims A but was made by M: %v", err)
	}
	_ = aPriv
}

// Q-HA-13: a changed byte anywhere, another context, and a short blob never open.
func TestSeal_QHA13_TamperingAndContext(t *testing.T) {
	aPriv, aPub := keypair(t)
	bPriv, bPub := keypair(t)
	blob, _ := Seal(aPriv, bPub, []byte("secret"), ctx)
	for i := range blob {
		bad := append([]byte{}, blob...)
		bad[i] ^= 0x01
		if _, err := Open(bPriv, aPub, bad, ctx); err == nil {
			t.Fatalf("byte %d changed and the blob still opened", i)
		}
	}
	if _, err := Open(bPriv, aPub, blob, []byte("dmzd/other")); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("another context: %v", err)
	}
	if _, err := Open(bPriv, aPub, blob[:20], ctx); !errors.Is(err, ErrCannotOpen) {
		t.Fatalf("a short blob: %v", err)
	}
	if _, err := Seal(aPriv, "not a key", []byte("x"), ctx); err == nil {
		t.Fatal("a bad recipient key was accepted")
	}
}
