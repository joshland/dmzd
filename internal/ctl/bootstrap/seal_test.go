// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"strings"
	"testing"
)

const sealFile = "var/lib/dmz/ha/seal.json"

// R-HA-53: bootstrap seals the node whose configured role is primary once the peer is pinned, and logs it.
func TestSeal_RHA53_BootstrapSealsThePrimaryWhenPairingCompletes(t *testing.T) {
	n := primaryNode(t)
	if n.exists(sealFile) {
		t.Fatal("sealed before pairing")
	}
	if rc := n.ctl("y\n", "--yes"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	if s := n.read(sealFile); !strings.Contains(s, `"sealed":true`) || !strings.Contains(s, `"how":"auto"`) {
		t.Errorf("seal file %q", s)
	}
	if n.mode(sealFile) != 0o600 {
		t.Errorf("mode %o", n.mode(sealFile))
	}
	if l := n.read("var/lib/dmz/ha/pair.log"); !strings.Contains(l, "seal on (auto, bootstrap") {
		t.Errorf("pair.log %q", l)
	}
}

// R-HA-53: --no-takeover pairs nothing, so nothing is sealed.
func TestSeal_RHA53_NoPairingNoSeal(t *testing.T) {
	n := primaryNode(t)
	if rc := n.ctl("", "--yes", "--no-takeover"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, n.err.String())
	}
	if n.exists(sealFile) {
		t.Error("sealed although pairing did not run")
	}
}

// R-HA-53: the secondary is not sealed by joining.
func TestSeal_RHA53_SecondaryIsNotSealedAutomatically(t *testing.T) {
	_, s, token, _ := pair(t)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 {
		t.Fatalf("join rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	if s.exists(sealFile) {
		t.Error("the secondary was sealed")
	}
}

// R-HA-53: while sealed, --join and --rotate-ha-secret refuse (naming `ha seal off`) and change nothing; a plain re-run is allowed.
func TestSeal_RHA53_BootstrapRefusesJoinAndRotateWhileSealed(t *testing.T) {
	cases := []struct {
		name string
		args []string
		join bool
	}{
		{"join", []string{"--yes", "--no-takeover"}, true},
		{"rotate", []string{"--yes", "--no-takeover", "--rotate-ha-secret"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, s, token, _ := pair(t)
			n := p
			args := tc.args
			if tc.join {
				n, args = s, append(args, "--join", token)
			}
			if !tc.join {
				n.put("etc/dmz/ha/vrrp.secret", "mine\n", 0o600)
			}
			n.put(sealFile, `{"sealed":true}`, 0o600)
			rc := n.ctl("", args...)
			if rc == 0 || !strings.Contains(n.out.String()+n.err.String(), "dmzctl ha seal off") {
				t.Fatalf("rc %d, no mention of the lifting command:\n%s%s", rc, n.out.String(), n.err.String())
			}
			if tc.join && n.exists("etc/dmz/ha/vrrp.secret") || !tc.join && n.read("etc/dmz/ha/vrrp.secret") != "mine\n" {
				t.Error("the secret was written or replaced while sealed")
			}
			n.put(sealFile, `{"sealed":false}`, 0o600)
			if rc := n.ctl("", args...); rc != 0 {
				t.Errorf("after seal off rc %d\n%s%s", rc, n.out.String(), n.err.String())
			}
		})
	}
	// a plain run (no rotate, no join) is not a secret overwrite and stays allowed while sealed
	p := primaryNode(t)
	p.put(sealFile, `{"sealed":true}`, 0o600)
	if rc := p.ctl("", "--yes", "--no-takeover"); rc != 0 {
		t.Errorf("a plain run while sealed: rc %d\n%s%s", rc, p.out.String(), p.err.String())
	}
}
