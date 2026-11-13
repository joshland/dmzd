// SPDX-License-Identifier: GPL-2.0-only

package overlay

import (
	"math/rand"
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func mdl(t *testing.T, peerKey string) *model.Model {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "render", "testdata", "ha-linklocal-fw", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	doc, err := config.Parse([]byte(s))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	m.Ha.PeerKey = peerKey
	return m
}

func TestAttach_QHA10_OnlyAPinnedPeerWithAnLLAddressActivates(t *testing.T) {
	_, peerPub, _ := pairing.NewKey(rand.New(rand.NewSource(1)))
	_, otherPub, _ := pairing.NewKey(rand.New(rand.NewSource(2)))
	for _, tc := range []struct {
		name    string
		haveKey bool
		pin     *pairing.Pin
		cfgKey  string
		want    bool
	}{
		{"no pair key", false, &pairing.Pin{Peer: peerPub, LL: "fe80::2"}, "", false},
		{"no pin", true, nil, "", false},
		{"pin without ll", true, &pairing.Pin{Peer: peerPub}, "", false},
		{"pinned", true, &pairing.Pin{Peer: peerPub, LL: "fe80::2%ha0"}, "", true},
		{"config pin equals", true, &pairing.Pin{Peer: peerPub, LL: "fe80::2"}, peerPub, true},
		{"config pin differs: mismatch", true, &pairing.Pin{Peer: peerPub, LL: "fe80::2"}, otherPub, false},
		{"not link-local", true, &pairing.Pin{Peer: peerPub, LL: "fd00::2"}, "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			rp := func(p string) string { return filepath.Join(root, p) }
			if tc.haveKey {
				if _, _, _, err := pairing.LoadOrCreateKey(rp(paths.HAPairKey), rand.New(rand.NewSource(3))); err != nil {
					t.Fatal(err)
				}
			}
			if tc.pin != nil {
				if err := pairing.SavePin(rp(paths.HAPeerPin), *tc.pin); err != nil {
					t.Fatal(err)
				}
			}
			m := mdl(t, tc.cfgKey)
			Attach(m, rp)
			if got := m.Ha.Overlay.Active(); got != tc.want {
				t.Errorf("active %v, want %v", got, tc.want)
			}
		})
	}
}

// R-SW-43, Q-HA-28: Attach marks the model as host-resolved, so "not active" means "not paired"; a model nobody attached to (the golden harness) is not.
func TestAttach_QHA28_MarksTheModelAsConsulted(t *testing.T) {
	m := mdl(t, "")
	if m.Ha.Overlay.Consulted {
		t.Fatal("a resolved model is not host-resolved")
	}
	Attach(m, func(p string) string { return filepath.Join(t.TempDir(), p) })
	if !m.Ha.Overlay.Consulted || m.Ha.Overlay.Active() {
		t.Errorf("consulted %v active %v: an attached, unpinned model is not paired", m.Ha.Overlay.Consulted, m.Ha.Overlay.Active())
	}
}
