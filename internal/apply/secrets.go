// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// joinHint is the way to the pair's secrets on a node that has none: the join pulls them from the primary, over the LAN when the HA link is not up yet.
const joinHint = "on the primary run `dmzctl bootstrap` (it shows the pairing token), then here `dmzctl bootstrap --join TOKEN`, with `--primary ADDR` (the primary's LAN address) when the HA link is not up yet"

// checkSecrets is R-APPLY-10: the HA secret and the sync key are checked before any change, whatever --tags selects. A missing one holds the HA
// component back (Q-CLI-23, owner 2026-12-08) and the rest of the apply runs: the NICs, their addresses and the firewall need no pair secret, and the
// join that brings the secrets needs them. A present but unsafe or malformed one still refuses the apply.
func (e *Engine) checkSecrets() error {
	e.warnUnsetSecrets()
	needs := false
	for _, f := range e.in.Plan.Files {
		if hasHASecret(f) {
			needs = true
		}
	}
	if err := e.checkFileSecrets(); err != nil {
		return err
	}
	var missing []string
	if needs {
		if _, _, err := e.FS.ReadSecret(e.in.Extras.HASecretFile); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, e.in.Extras.HASecretFile)
		}
	}
	if k := e.in.Extras.HASyncKeyFile; k != "" {
		if _, _, err := e.FS.ReadSecret(k); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, k)
		}
	}
	if len(missing) > 0 {
		e.haHeld = strings.Join(missing, " and ")
		e.report.NonFatal = append(e.report.NonFatal, fmt.Sprintf("HA held: %s missing, so keepalived, conntrackd and the HA guard are not configured or started by this apply; everything else is applied. To finish: %s; the next apply starts HA (R-APPLY-10)", e.haHeld, joinHint))
		return nil
	}
	if needs {
		file := e.in.Extras.HASecretFile
		b, err := e.readSecretFile(file)
		if err != nil {
			return err
		}
		e.secret = strings.TrimSpace(string(b))
		if n := len(e.secret); n < 1 || n > 8 {
			return fail("The HA secret in %s must be 1 to 8 characters (the VRRP PASS limit; keepalived rejects a longer one and the install step then fails with a bare \"failed to validate\").", file)
		}
	}
	if k := e.in.Extras.HASyncKeyFile; k != "" {
		b, fi, err := e.FS.ReadSecret(k) // R-SEC-16: no symlink, the metadata of the open descriptor
		bad := err != nil || (fi.Mode != 0o600 && fi.Mode != 0o400) || (e.Opt.Root == "" && fi.Owner != "root")
		if bad {
			return fail("HA sync key file %s is missing, or is not owned by root with mode 0600 (or 0400). Both nodes need the same content, at least 32 bytes (umask 077; head -c 48 /dev/urandom | base64 -w0 > %s; copy it to the peer).", k, k)
		}
		if len(strings.TrimSpace(string(b))) < 32 {
			return fail("The HA sync key in %s must be at least 32 bytes (the HMAC key of the guard's channel; the VRRP secret is too short for that).", k)
		}
	}
	return nil
}

// checkFileSecrets is R-IPSEC-11: a secret file a plan file takes content from (an IPsec PSK or private key) must be a regular file of root with no group or
// other bits; a missing one is the warning of R-APPLY-63 and not an error here.
func (e *Engine) checkFileSecrets() error {
	seen := map[string]bool{}
	for _, f := range e.in.Plan.Files {
		for _, p := range secretPaths(f) {
			if seen[p] {
				continue
			}
			seen[p] = true
			_, fi, err := e.FS.ReadSecret(p)
			switch {
			case err != nil && errors.Is(err, fs.ErrNotExist):
				continue
			case err != nil:
				return fail("secret file %s (used by %s) cannot be read: %v (a regular file, not a symbolic link)", p, f.Path, err)
			case fi.Mode&0o077 != 0 || (e.Opt.Root == "" && fi.Owner != "root"):
				return fail("secret file %s (used by %s) must be owned by root with mode 0600 (chown root: %s; chmod 600 %s).", p, f.Path, p, p)
			}
		}
	}
	return nil
}

// readSecretFile reads the HA secret file under R-SEC-16 and the rules of R-APPLY-10.
func (e *Engine) readSecretFile(file string) ([]byte, error) { // R-VAL-15
	b, fi, err := e.FS.ReadSecret(file)
	if err != nil {
		return nil, fail("HA secret file %s is missing, or is a symbolic link or not a regular file (%v). On the primary `dmzctl bootstrap` makes it; on the secondary %s.", file, err, joinHint)
	}
	if fi.Mode&0o077 != 0 || (e.Opt.Root == "" && fi.Owner != "root") {
		return nil, fail("HA secret file %s must be owned by root with mode 0600 (chown root: %s; chmod 600 %s); the VRRP password is in it.", file, file, file)
	}
	return b, nil
}

// finalize is R-APPLY-40: systemd-resolved and /etc/resolv.conf.
func (e *Engine) finalize(ctx context.Context) error {
	var resolvers []string
	if e.in.Extras.DNSEnabled {
		if e.live() {
			if strings.TrimSpace(e.run(ctx, "systemctl", "is-active", "dnsdist.service").Stdout) == "active" {
				resolvers = []string{"127.0.0.1"}
			}
		}
	} else {
		resolvers = e.in.Extras.WanDNS
	}
	if len(resolvers) == 0 {
		return nil
	}
	if e.services() {
		if err := e.convergeResolved(ctx); err != nil {
			return err
		}
	}
	var b strings.Builder
	b.WriteString("# Managed by dmzd\n")
	for _, r := range resolvers {
		b.WriteString("nameserver " + r + "\n")
	}
	want := b.String()
	cur, err := e.FS.ReadFile("/etc/resolv.conf")
	fi, lerr := e.FS.Lstat("/etc/resolv.conf")
	if err == nil && lerr == nil && string(cur) == want && fi.Mode == 0o644 && !fi.IsLink {
		return nil
	}
	if e.Opt.Check {
		e.report.change("would write /etc/resolv.conf")
		return nil
	}
	if lerr == nil && fi.IsLink {
		_ = e.FS.Remove("/etc/resolv.conf") // a symlink there becomes a regular file
	}
	if err := e.FS.WriteFile("/etc/resolv.conf", []byte(want), 0o644); err != nil {
		return fail("cannot write /etc/resolv.conf: %v", err)
	}
	e.report.change("wrote /etc/resolv.conf")
	return nil
}

// convergeResolved disables and stops systemd-resolved; a missing unit is not an error.
func (e *Engine) convergeResolved(ctx context.Context) error {
	if e.Opt.Check {
		return nil
	}
	return e.convergeServices(ctx, []plan.Service{{Name: "systemd-resolved.service", Enabled: false, State: strp("stopped")}})
}

// warnUnsetSecrets is R-APPLY-63, a warning for now (owner, 2026-12-06: "we should leave it as a warning for at least a few versions. We need to see
// this in the hands of real admins"): every secret file the document references that is missing, empty or unreadable is named in the report's
// non-fatal list with the command that sets it. The HA files the apply cannot run without still fail below.
func (e *Engine) warnUnsetSecrets() {
	for _, r := range e.in.Extras.Secrets {
		b, _, err := e.FS.ReadSecret(r.Path)
		why := ""
		switch {
		case err != nil && errors.Is(err, fs.ErrNotExist):
			why = "missing"
		case err != nil:
			why = "unreadable (" + err.Error() + ")"
		case len(strings.TrimSpace(string(b))) == 0:
			why = "empty"
		case r.Key == secretfiles.KeyIPsecPSK && secretfiles.PSKMeaningChanged(string(b)):
			// R-SEC-59: before 2.5.8 strongSwan read this key differently (cut at a #, spaces joined); now it gets every character.
			e.report.NonFatal = append(e.report.NonFatal, fmt.Sprintf("warning: the pre-shared key in %s contains # { } \" or more than one space in a row: "+
				"since dmzd 2.5.8 the tunnel uses the whole key as written, where before strongSwan used only part of it. If the tunnel does not come up, "+
				"set the same key on both ends with: dmzctl secret set %s (R-SEC-59)", r.Path, r.Path))
			continue
		default:
			continue
		}
		how := "dmzctl secret set " + r.Path
		if r.Kind == "hex" || r.Kind == "wg" || r.Kind == "token" {
			how = "dmzctl secret generate " + r.Path + " --kind " + r.Kind + ", or " + how
		}
		tail := "R-APPLY-63: a warning in this release, an error later"
		if r.Key == "ha.auth_pass_file" || r.Key == "ha.sync_key_file" {
			// A pair's own secrets are not left for later: without them HA is held (R-APPLY-10; a field unit read the warning as harmless, 2026-12-08).
			tail = "R-APPLY-63: HA is held until it is there; on the secondary it is the primary's file, `dmzctl ha peer recover` shows the steps"
		}
		e.report.NonFatal = append(e.report.NonFatal, fmt.Sprintf("warning: secret %s (%s) is %s; %s needs it. Set it with: %s (%s)",
			r.Path, r.Key, why, r.Purpose, how, tail))
	}
}
