// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"os"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

// The tunnel-key conditions (docs/admin/ALERT-CATALOGUE.md, Q-HA-8, Q-CLI-14). They are plain functions of the key files and the peer's digests, so the daemon's
// alert rules and `dmzctl doctor` report the same things. Neither changes a key: the admin fixes a difference by hand.

// KeyTunnel is one tunnel's key files on this node, as paths on disk (the root already applied).
type KeyTunnel struct {
	Name    string
	Private string // <KeyDir>/private.key, mode 0600
	Public  string // <KeyDir>/public.key
}

// KeyDiffHold is how long a key difference with the peer must last before it is an alert (AL-HA-11's hold in the catalogue).
const KeyDiffHold = 60 * time.Second

// WGKeyConds returns AL-WG-1 (private key missing), AL-WG-2 (private key mode not 0600) and AL-WG-3 (public key missing) for each tunnel.
// R-ALERT-6: AL-WG-1 to 3
func WGKeyConds(ts []KeyTunnel) []Cond {
	var out []Cond
	for _, t := range ts {
		fi, err := os.Stat(t.Private)
		switch {
		case err != nil:
			out = append(out, Cond{ID: "AL-WG-1", Subject: t.Name, Class: Problem, Severity: "critical",
				Reason: "the private key of tunnel " + t.Name + " is missing (" + t.Private + "): the tunnel cannot come up"})
		case fi.Mode().Perm() != 0o600:
			out = append(out, Cond{ID: "AL-WG-2", Subject: t.Name, Class: Problem, Severity: "critical",
				Reason: fmt.Sprintf("the private key of tunnel %s is mode %04o, not 0600 (%s): other users on the node can read it", t.Name, fi.Mode().Perm(), t.Private)})
		}
		if _, err := os.Stat(t.Public); err != nil {
			out = append(out, Cond{ID: "AL-WG-3", Subject: t.Name, Class: Problem, Severity: "warning",
				Reason: "the public key of tunnel " + t.Name + " is missing (" + t.Public + ")"})
		}
	}
	return out
}

// HAKeyConds returns AL-HA-11 for each tunnel of names whose public key differs from the HA peer's, or that the peer does not have. local and peer map
// tunnel names to the SHA-256 (hex) of the public key. A peer that cannot be asked gives no condition: that is a warning in `dmzctl doctor`, not a
// difference in the keys.
// R-ALERT-6: AL-HA-11
func HAKeyConds(names []string, local, peer map[string]string, peerErr error) []Cond {
	if peerErr != nil {
		return nil
	}
	var out []Cond
	for _, name := range names {
		mine, ok := local[name]
		if !ok {
			continue // no public key here: WGKeyConds reports it
		}
		theirs, ok := peer[name]
		switch {
		case !ok:
			out = append(out, Cond{ID: "AL-HA-11", Subject: name, Class: Problem, Severity: "warning", For: KeyDiffHold,
				Req: "Q-HA-8", Reason: "the HA peer has no public key for tunnel " + name + ": fix by hand"})
		case theirs != mine:
			out = append(out, Cond{ID: "AL-HA-11", Subject: name, Class: Problem, Severity: "warning", For: KeyDiffHold,
				Req: "Q-HA-8", Reason: "the public key of tunnel " + name + " differs from the HA peer's: this may be malfeasance or a DR leftover, so fix it by hand"})
		}
	}
	return out
}

// SysctlConds returns AL-SYS-1 for each dangerous sysctl key that overrides a core feature (Q-CFG-4 rule 3); other dangerous keys raise nothing.
func SysctlConds(act []sysctl.Active) []Cond {
	var out []Cond
	for _, a := range act {
		if a.Severity != sysctl.SevCritical {
			continue
		}
		out = append(out, Cond{ID: "AL-SYS-1", Subject: a.Key, Class: Problem, Severity: "critical", Req: "Q-CFG-4",
			Reason: fmt.Sprintf("the dangerous sysctl override %s=%v alters a core feature of the firewall", a.Key, a.Value)})
	}
	return out
}
