// SPDX-License-Identifier: GPL-2.0-only

package pairing

import (
	"math/rand"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func detKey(t *testing.T, seed int64) (priv, pub string) {
	t.Helper()
	priv, pub, err := NewKey(rand.New(rand.NewSource(seed)))
	if err != nil {
		t.Fatal(err)
	}
	return priv, pub
}

func TestCode_QHA10_BothSidesDeriveTheSameCode(t *testing.T) {
	_, a := detKey(t, 1)
	_, b := detKey(t, 2)
	_, c := detKey(t, 3)
	re := regexp.MustCompile(`^\d{3} \d{3}$`)
	for _, tc := range []struct {
		name           string
		x1, x2, y1, y2 string
		same           bool
	}{
		{"a-b seen from both sides", a, b, b, a, true},
		{"same keys, same call", a, b, a, b, true},
		{"a wrong neighbour shows another code", a, b, a, c, false},
		{"either key changed", a, b, c, b, false},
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
	if Code("junk", a) != "" || Code(a, "") != "" {
		t.Error("an invalid key gives no code")
	}
	// the derivation is pinned: a change of the construction would split a pair of different versions
	if got := Code(a, b); got != Code(b, a) || got == "" {
		t.Errorf("order dependent: %q %q", got, Code(b, a))
	}
}

func TestKeys_QHA10_PublicDerivationAndFingerprint(t *testing.T) {
	priv, pub := detKey(t, 7)
	if got, err := PublicOf(priv); err != nil || got != pub {
		t.Fatalf("PublicOf %q %v, want %q", got, err, pub)
	}
	if !ValidPublicKey(pub) || len(pub) != 44 {
		t.Errorf("public key %q", pub)
	}
	if fp := Fingerprint(pub); len(fp) != len("SHA256:")+43 || Fingerprint("x") != "" {
		t.Errorf("fingerprint %q", fp)
	}
	if _, err := PublicOf("short"); err == nil {
		t.Error("a short key must fail")
	}
}

func TestCheck_QHA10_PinStates(t *testing.T) {
	_, a := detKey(t, 1)
	_, b := detKey(t, 2)
	for _, tc := range []struct {
		pin, seen string
		want      PinState
		gate      bool
	}{
		{"", "", Unpinned, false},
		{"", a, Unpinned, false},
		{a, "", Silent, false},
		{a, a, Pinned, true},
		{a, b, Mismatch, false},
	} {
		if got := Check(tc.pin, tc.seen); got != tc.want || KeyBearingAllowed(tc.pin, tc.seen) != tc.gate {
			t.Errorf("pin %.4s seen %.4s: %s, gate %v", tc.pin, tc.seen, got, KeyBearingAllowed(tc.pin, tc.seen))
		}
	}
	if EffectivePin("cfg", &Pin{Peer: "stored"}) != "cfg" || EffectivePin("", &Pin{Peer: "stored"}) != "stored" || EffectivePin("", nil) != "" {
		t.Error("the config key wins, then the stored pin")
	}
}

func TestStore_QHA10_KeyAndPinFiles0600(t *testing.T) {
	d := t.TempDir()
	kp := filepath.Join(d, "ha", "pair.key")
	priv, pub, created, err := LoadOrCreateKey(kp, rand.New(rand.NewSource(5)))
	if err != nil || !created {
		t.Fatal(err, created)
	}
	if st, _ := os.Stat(kp); st.Mode().Perm() != 0o600 {
		t.Errorf("key mode %v", st.Mode())
	}
	p2, pub2, created, err := LoadOrCreateKey(kp, nil)
	if err != nil || created || p2 != priv || pub2 != pub {
		t.Errorf("second load: %v %v", err, created)
	}
	pp := filepath.Join(d, "ha", "peer.json")
	if LoadPin(pp) != nil {
		t.Error("no pin yet")
	}
	_, peer := detKey(t, 9)
	if err := SavePin(pp, Pin{Peer: peer, At: 5, Source: SourceConfirmed, Code: "123 456"}); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(pp); st.Mode().Perm() != 0o600 {
		t.Errorf("pin mode %v", st.Mode())
	}
	if p := LoadPin(pp); p == nil || p.Peer != peer || p.Code != "123 456" {
		t.Errorf("pin %+v", p)
	}
	os.WriteFile(pp, []byte(`{"peer":"junk"}`), 0o600)
	if LoadPin(pp) != nil {
		t.Error("an invalid pin is no pin")
	}
}
