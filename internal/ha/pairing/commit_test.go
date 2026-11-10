// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"bytes"
	"encoding/base64"
	"math/rand"
	"regexp"
	"testing"
)

// vecShare builds the share of the contract's test vector (docs/contracts/ha-lease.md 3): key bytes start..start+31, nonce byte base+i%16.
func vecShare(start, base byte) Share {
	k, n := make([]byte, 32), make([]byte, 32)
	for i := range k {
		k[i] = start + byte(i)
		n[i] = base + byte(i%16)
	}
	return Share{Pub: base64.StdEncoding.EncodeToString(k), Nonce: n}
}

func randShare(r *rand.Rand) Share {
	k, n := make([]byte, 32), make([]byte, 32)
	r.Read(k)
	r.Read(n)
	return Share{Pub: base64.StdEncoding.EncodeToString(k), Nonce: n}
}

// The vectors were computed independently (Python hashlib) from the construction in the contract.
func TestCommit_RSW38_ContractVectors(t *testing.T) {
	a, b := vecShare(0, 0xa0), vecShare(32, 0xb0)
	for _, tc := range []struct {
		name string
		got  string
		want string
	}{
		{"commit A", Commit(a), "86bae5259e5568d23f885d257f9afda77cd1361532481789ea00c5126e089014"},
		{"commit B", Commit(b), "de401ebf09a7d9c229b16bbce87521dbf20dc0a7f9c5217939659913abe48e73"},
		{"code A,B", Code(a, b), "497 419"},
		{"code B,A", Code(b, a), "497 419"},
	} {
		if tc.got != tc.want {
			t.Errorf("%s: %q, want %q", tc.name, tc.got, tc.want)
		}
	}
}

func TestCode_RSW38_BothSidesDeriveTheSameCode(t *testing.T) {
	r := rand.New(rand.NewSource(1))
	a, b, c := randShare(r), randShare(r), randShare(r)
	a2 := Share{Pub: a.Pub, Nonce: randShare(r).Nonce} // the same key, another nonce
	re := regexp.MustCompile(`^\d{3} \d{3}$`)
	for _, tc := range []struct {
		name           string
		x1, x2, y1, y2 Share
		same           bool
	}{
		{"seen from both sides", a, b, b, a, true},
		{"same shares", a, b, a, b, true},
		{"a wrong neighbour shows another code", a, b, a, c, false},
		{"either key changed", a, b, c, b, false},
		{"the same key with a new nonce", a, b, a2, b, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c1, c2 := Code(tc.x1, tc.x2), Code(tc.y1, tc.y2)
			if !re.MatchString(c1) || !re.MatchString(c2) {
				t.Fatalf("codes %q %q", c1, c2)
			}
			if (c1 == c2) != tc.same {
				t.Errorf("%q vs %q, same=%v", c1, c2, tc.same)
			}
		})
	}
	short := Share{Pub: a.Pub, Nonce: []byte{1}}
	if Code(Share{Pub: "junk", Nonce: a.Nonce}, b) != "" || Code(a, short) != "" || Commit(short) != "" {
		t.Error("an invalid share gives no code and no commitment")
	}
}

// A version 1 code (keys only) is never the version 2 code of the same keys: the labels differ.
func TestCode_RSW38_LabelsAreDomainSeparated(t *testing.T) {
	if CodeLabel == CodeLabelV2 || CodeLabelV2 == CommitLabel || CodeLabel == CommitLabel {
		t.Fatal("labels must differ")
	}
}

func TestVerifyReveal_RSW38_TheCommitmentBinds(t *testing.T) {
	r := rand.New(rand.NewSource(2))
	a := randShare(r)
	com := Commit(a)
	other := randShare(r)
	for _, tc := range []struct {
		name string
		s    Share
		ok   bool
	}{
		{"the committed share", a, true},
		{"another key, same nonce", Share{Pub: other.Pub, Nonce: a.Nonce}, false},
		{"same key, another nonce", Share{Pub: a.Pub, Nonce: other.Nonce}, false},
		{"truncated nonce", Share{Pub: a.Pub, Nonce: a.Nonce[:16]}, false},
	} {
		if got := VerifyReveal(com, tc.s); got != tc.ok {
			t.Errorf("%s: %v", tc.name, got)
		}
	}
	if VerifyReveal("", a) || VerifyReveal("zz", a) {
		t.Error("an empty or malformed commitment verifies nothing")
	}
}

// Grinding (review D-7). Version 1: the code depended on the keys only, so an attacker who knew the honest key ground one of its own until the code
// matched. Version 2: the attacker's key is fixed by its commitment before the honest nonce exists, so for a fixed attacker share the code is uniform in
// the honest nonce, and a key ground afterwards no longer opens the commitment.
func TestCode_RSW38_GrindingCannotChooseTheCode(t *testing.T) {
	r := rand.New(rand.NewSource(3))
	honest := randShare(r) // the node whose console shows the code
	peerB := randShare(r)  // the real other node, whose code the attacker must match
	target := Code(honest, peerB)
	attacker := randShare(r)
	commitment := Commit(attacker) // what the attacker sent first

	// after the reveal the attacker knows the honest share and grinds keys until the code matches the target
	var ground Share
	found := false
	limit := 6000000
	if testing.Short() {
		limit = 0
	}
	for i := 0; i < limit && !found; i++ {
		g := randShare(r)
		if Code(honest, g) == target {
			ground, found = g, true
		}
	}
	if !testing.Short() {
		if !found {
			t.Fatal("the grinding loop found no match in 6M tries (expected about 1M)")
		}
		if VerifyReveal(commitment, ground) {
			t.Fatal("a share ground after the reveal opened the earlier commitment")
		}
	}
	// before the reveal: for the committed attacker share, the code over 5000 honest nonces matches a fixed target at about the chance rate (0.5%), and
	// the honest nonce, not the attacker, picks it: the attacker's best guess is right one time in 10^6.
	hits := 0
	for i := 0; i < 5000; i++ {
		h := Share{Pub: honest.Pub, Nonce: randShare(r).Nonce}
		if Code(h, attacker) == target {
			hits++
		}
	}
	if hits > 10 {
		t.Errorf("the code matched the target %d times in 5000 nonces", hits)
	}
	// the code does depend on the honest nonce
	distinct := map[string]bool{}
	for i := 0; i < 50; i++ {
		distinct[Code(Share{Pub: honest.Pub, Nonce: randShare(r).Nonce}, attacker)] = true
	}
	if len(distinct) < 45 {
		t.Errorf("only %d distinct codes over 50 nonces", len(distinct))
	}
}

func TestNewNonce_RSW38(t *testing.T) {
	a, err := NewNonce(rand.New(rand.NewSource(4)))
	b, _ := NewNonce(rand.New(rand.NewSource(5)))
	if err != nil || len(a) != NonceLen || bytes.Equal(a, b) {
		t.Fatalf("%x %x %v", a, b, err)
	}
	if _, err := NewNonce(bytes.NewReader([]byte{1, 2})); err == nil {
		t.Error("a short entropy source must fail")
	}
}
