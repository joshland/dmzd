// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-67: dns is on, systemd-resolved is active and /etc/resolv.conf is the stub symlink: a warning; any other combination is silent.
func TestDiagnose_RCLI67_ResolvedStubWarns(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		link   string // "" = a regular file
		nilFn  bool
		warn   bool
	}{
		{"active with the stub symlink", true, "/run/systemd/resolve/stub-resolv.conf", false, true},
		{"active, resolv.conf is a plain file", true, "", false, false},
		{"not active", false, "/run/systemd/resolve/stub-resolv.conf", false, false},
		{"the daemon's report does not ask", true, "/run/systemd/resolve/stub-resolv.conf", true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tunnels)
			_ = os.MkdirAll(filepath.Join(f.root, "etc"), 0o755)
			rc := filepath.Join(f.root, "etc/resolv.conf")
			if tc.link != "" {
				_ = os.Symlink(tc.link, rc)
			} else {
				_ = os.WriteFile(rc, []byte("nameserver 9.9.9.9\n"), 0o644)
			}
			env := Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: zonesOfFile(t, f.cfg)}
			if !tc.nilFn {
				env.ResolvedActive = func() bool { return tc.active }
			}
			got := false
			for _, x := range Diagnose(env) {
				if x.Check == "dns.resolved" {
					got = x.Level == Warn
				}
			}
			if got != tc.warn {
				t.Errorf("warning %v, want %v", got, tc.warn)
			}
		})
	}
}

// R-CLI-107: dmzd.service not active on a configured box is a warning that names the rollback difference; active, or the daemon's own report (nil),
// is silent. There was no such row before (NEXT-RELEASE 2026-11-21).
func TestDiagnose_RCLI107_DaemonOffWarns(t *testing.T) {
	for _, tc := range []struct {
		name   string
		active bool
		nilFn  bool
		warn   bool
	}{
		{"not running", false, false, true},
		{"running", true, false, false},
		{"the daemon's own report", false, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tunnels)
			env := Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(), PeerZones: zonesOfFile(t, f.cfg)}
			if !tc.nilFn {
				env.DaemonActive = func() bool { return tc.active }
			}
			got := false
			for _, x := range Diagnose(env) {
				if x.Check == "dmzd" {
					got = x.Level == Warn && strings.Contains(x.Text, "no rollback timer")
				}
			}
			if got != tc.warn {
				t.Errorf("warning %v, want %v", got, tc.warn)
			}
		})
	}
}
