// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestWarnings_RIPSEC12_WeakOverrideAndNamePeer: the fixture's `cloud` tunnel accepts a SHA-1 suite on purpose (a warning naming it) and the others, with
// address peers, give none; a tunnel whose peer is a name gives the R-IPSEC-24 warning.
func TestWarnings_RIPSEC12_WeakOverrideAndNamePeer(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "render", "testdata", "ipsec-single", "gateway.yml"))
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, doc string
		weak, dns bool
	}{
		{"as written", string(b), true, false},
		{"a name for hq", strings.Replace(string(b), "peer: 198.51.100.7", "peer: gw.example.org", 1), true, true},
	} {
		d, err := config.Parse([]byte(tc.doc))
		if err != nil {
			t.Fatal(err)
		}
		m, err := model.Resolve(d.(*config.Map))
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got := strings.Join(Warnings(m), "\n")
		if has := strings.Contains(got, "weak suite aes256-sha1-modp2048 is accepted by weak_override"); has != tc.weak {
			t.Errorf("%s: weak warning %v, want %v: %q", tc.name, has, tc.weak, got)
		}
		if has := strings.Contains(got, "ipsec tunnel 'hq': the peer is a name"); has != tc.dns {
			t.Errorf("%s: name warning %v, want %v: %q", tc.name, has, tc.dns, got)
		}
	}
}
