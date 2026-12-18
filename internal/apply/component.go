// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

const haPlaceholder = "@@HA_SECRET@@"

// secretToken is a file's reference to another file whose content goes into it when it is installed (R-IPSEC-11): @@SECRET:<absolute path>@@, the content
// as it is, or @@PSK:<absolute path>@@, an IPsec pre-shared key written as strongSwan's `0s<base64>` (R-SEC-59). The plan holds the token, never the
// secret; the file that carries it is mode 0600.
var secretToken = regexp.MustCompile(`@@(?:SECRET|PSK):([^@\s]+)@@`)

// hasHASecret and hasSecret are true only for a file the renderer marked (R-SEC-58): text of the configuration never turns another file into one that holds a secret.
func hasHASecret(f *plan.File) bool { return f.Secret && strings.Contains(f.Content, haPlaceholder) }

func hasSecret(f *plan.File) bool {
	return f.Secret && (hasHASecret(f) || secretToken.MatchString(f.Content))
}

// secretPaths are the files a plan file takes secrets from.
func secretPaths(f *plan.File) []string {
	if !f.Secret {
		return nil
	}
	var out []string
	for _, m := range secretToken.FindAllStringSubmatch(f.Content, -1) {
		out = append(out, m[1])
	}
	return out
}

// compFiles and compServices select a component's entries; "other" is everything that is not a known component (R-APPLY-23).
func (e *Engine) compFiles(comp string) []*plan.File {
	var out []*plan.File
	for _, f := range e.in.Plan.Files {
		if e.haHeld != "" && hasHASecret(f) { // R-APPLY-10: never written with an empty secret
			continue
		}
		c := f.Component
		if c == "" {
			c = "other"
		}
		if (comp == "other" && !knownComponents[c]) || c == comp {
			out = append(out, f)
		}
	}
	return out
}

func (e *Engine) compServices(comp string) []plan.Service {
	var out []plan.Service
	for _, s := range e.in.Plan.Services {
		c := s.Component
		if c == "" {
			c = "other"
		}
		if (comp == "other" && !knownComponents[c]) || c == comp {
			out = append(out, s)
		}
	}
	return out
}

// converge is R-APPLY-24: keys, directories, files, handlers, services of one component.
func (e *Engine) converge(ctx context.Context, comp string) error {
	files, services := e.compFiles(comp), e.compServices(comp)
	// 1 keys
	if comp == "vpn" && len(e.in.Extras.Tunnels) > 0 {
		if err := e.wgKeys(ctx); err != nil {
			return err
		}
	}
	if comp == "network" && len(e.in.Extras.AdminKeys) > 0 {
		if err := e.adminKeys(ctx); err != nil {
			return err
		}
	}
	if comp == "network" && e.in.Extras.LinkOverlayKey != "" {
		if err := e.linkOverlayKey(); err != nil {
			return err
		}
	}
	if comp == "dns" && e.in.Extras.DNSEnabled && !e.Opt.Check {
		if err := e.consoleKey(ctx); err != nil {
			return err
		}
	}
	// 2 directories of the files
	if !e.Opt.Check {
		seen := map[string]bool{}
		for _, f := range files {
			d := path.Dir(f.Path)
			if !seen[d] {
				seen[d] = true
				if _, err := e.FS.Lstat(d); notExist(err) {
					if err := e.FS.MkdirAll(d); err != nil {
						return fail("cannot create %s: %v", d, err)
					}
				}
			}
		}
	}
	// 3 the keepalived track file (R-APPLY-37)
	if comp == "ha" && len(files) > 0 && !e.Opt.Check {
		if err := e.FS.MkdirAll("/run/dmz"); err != nil {
			return fail("cannot create /run/dmz: %v", err)
		}
		// R-HA-6: the maintenance track_file, seeded 0 when missing (tmpfs: a reboot clears it)
		if _, err := e.FS.Lstat("/run/dmz/ha.maint"); notExist(err) {
			if err := e.FS.WriteFile("/run/dmz/ha.maint", []byte("0\n"), 0o644); err != nil {
				return fail("cannot create /run/dmz/ha.maint: %v", err)
			}
		}
	}
	// 4 console key group
	if g := e.family().DnsdistGroupName(); comp == "dns" && e.in.Extras.DNSEnabled && !e.Opt.Check && e.Opt.SetOwner && e.FS.HasGroup(g) { // R-APPLY-3: the family's group
		if _, err := e.FS.Lstat("/etc/dmz/dns-console.key"); err == nil {
			_ = e.FS.Chown("/etc/dmz/dns-console.key", "root", g)
			_ = e.FS.Chmod("/etc/dmz/dns-console.key", 0o640)
		}
	}
	// 5 files: without the secret first, then with it
	var changed []*plan.File
	var failed []string
	for _, secret := range []bool{false, true} {
		for _, f := range files {
			if hasSecret(f) != secret {
				continue
			}
			ch, err := e.install(ctx, f)
			if err != nil {
				failed = append(failed, err.Error())
				continue
			}
			if ch {
				changed = append(changed, f)
			}
		}
	}
	// 7 notify and flush. Q-APPLY-8 (3): the files installed before a failure keep their handlers, because the next apply sees them
	// unchanged and would never notify; so the flush runs before the failure is reported.
	for _, f := range changed {
		for _, n := range f.Notify {
			// R-APPLY-27: vpn:<ns> becomes the pending namespace list
			if ns, ok := strings.CutPrefix(n, "vpn:"); ok {
				e.addVPN(ns)
				continue
			}
			e.notified[n] = true
		}
	}
	if len(e.vpnPend) > 0 {
		e.notified["reload vpn namespaces"] = true
	}
	if len(failed) > 0 {
		if err := e.flush(ctx); err != nil {
			failed = append(failed, err.Error())
		}
		return fail("%s", strings.Join(failed, "\n"))
	}
	// 6 the bird.conf link (notifies reload bird, flushed with the rest)
	if comp == "bird" && e.in.Extras.BirdConfigFile != "" {
		if err := e.birdLink(); err != nil {
			return err
		}
	}
	// R-APPLY-39: port 53 is freed before the flush, whose `restart dnsdist` starts dnsdist on the wildcard: a running systemd-resolved stub (socket-
	// activated, so it may be back after R-APPLY-40 stopped it) would make that start fail with "Address already in use" (local KVM test V9,
	// 2026-11-22). Step 9 runs it again after the flush; the second run finds no stub and does nothing.
	if comp == "dns" && e.in.Extras.DNSEnabled && e.live() {
		e.freePort53(ctx)
	}
	if err := e.flush(ctx); err != nil {
		return err
	}
	e.vpnPend = nil
	// 8 nftables.service enabled at boot, never started
	if e.services() && comp == "firewall" && e.in.Plan.File("/etc/nftables.conf") != nil {
		if err := e.enableOnly(ctx, "nftables.service"); err != nil {
			return err
		}
	}
	// 9 free port 53
	if comp == "dns" && e.in.Extras.DNSEnabled {
		if err := e.flush(ctx); err != nil {
			return err
		}
		if e.live() {
			e.freePort53(ctx)
		}
	}
	// 10 services (Q-APPLY-8 (1): the HA guard is stopped when the plan no longer has it)
	if comp == "ha" && !e.Opt.Check {
		have := false
		for _, s := range services {
			if s.Name == "dmz-ha-guard.service" {
				have = true
			}
		}
		if !have {
			services = append(services, plan.Service{Name: "dmz-ha-guard.service", Component: "ha", Enabled: false, State: strp("stopped")})
		}
	}
	// R-IPSEC-5: the last IPsec tunnel is gone (its swanctl.conf is stale): charon stops, so no SA outlives its configuration
	if comp == "vpn" && !e.Opt.Check {
		have := false
		for _, s := range services {
			have = have || s.Name == "strongswan.service"
		}
		for _, p := range e.stale {
			if !have && strings.HasSuffix(p, "/swanctl/swanctl.conf") {
				services = append(services, plan.Service{Name: "strongswan.service", Component: "vpn", Enabled: false, State: strp("stopped")})
				have = true
			}
		}
	}
	// R-FW-49: the last firewall.publish entry is gone (its units are stale): the proxy and its ports are closed before the files go
	if comp == "firewall" && !e.Opt.Check {
		for _, p := range e.stale {
			if p == "/etc/systemd/system/dmz-publish.service" {
				services = append(services, plan.Service{Name: "dmz-publish.service", Component: comp, State: strp("stopped")},
					plan.Service{Name: "dmz-publish.socket", Component: comp, State: strp("stopped")})
				break
			}
		}
	}
	// R-LOG-15: logging.ship.loki was removed (dmz.toml is stale): Vector stops and is disabled, so nothing ships without its configuration
	if comp == "logging" && !e.Opt.Check && len(services) == 0 {
		for _, p := range e.stale {
			if p == "/etc/vector/dmz.toml" {
				services = append(services, plan.Service{Name: "vector.service", Component: "logging", Enabled: false, State: strp("stopped")})
				break
			}
		}
	}
	return e.convergeServices(ctx, services)
}

func strp(s string) *string { return &s }

func (e *Engine) addVPN(ns string) {
	for _, x := range e.vpnPend {
		if x == ns {
			return
		}
	}
	e.vpnPend = append(e.vpnPend, ns)
}

func (e *Engine) notify(h string) { e.notified[h] = true }

// content is the file's final content (R-APPLY-26: the secret substituted, only in a file marked for it, R-SEC-58).
func (e *Engine) content(f *plan.File) []byte {
	c := f.Content
	if !f.Secret {
		return []byte(c)
	}
	if hasHASecret(f) {
		c = strings.ReplaceAll(c, haPlaceholder, e.secret)
	}
	c = secretToken.ReplaceAllStringFunc(c, func(tok string) string { // R-IPSEC-11: read at install; a missing file is a warning elsewhere (R-APPLY-63) and an empty value here
		p := secretToken.FindStringSubmatch(tok)[1]
		if secretfiles.Confine(secretfiles.KeyIPsecPSK, p) != "" && secretfiles.Confine(secretfiles.KeyIPsecKey, p) != "" {
			return "" // R-SEC-58: only the files these keys may name
		}
		b, _, err := e.FS.ReadSecret(p)
		if err != nil {
			return ""
		}
		if strings.HasPrefix(tok, "@@PSK:") { // R-SEC-59
			return secretfiles.PSKValue(string(b))
		}
		return strings.TrimSpace(string(b))
	})
	return []byte(c)
}

// install is R-APPLY-25. It reports whether the file changed.
func (e *Engine) install(ctx context.Context, f *plan.File) (bool, error) {
	if f.Secret && f.Mode&0o007 != 0 { // R-SEC-58
		return false, fail("%s: a file that holds a secret must be closed to other users (mode %04o)", f.Path, f.Mode)
	}
	want := e.content(f)
	cur, err := e.FS.ReadFile(f.Path)
	if f.KeepLines {
		if err != nil && !notExist(err) { // R-CFG-64: never replace entries that could not be read
			return false, fail("%s: cannot read the entries to keep: %v", f.Path, err)
		}
		want = keepHosts(want, cur)
	}
	info, ierr := e.FS.Stat(f.Path)
	exists := err == nil && ierr == nil
	if exists {
		sum := sha256.Sum256(cur)
		e.fact("file:"+f.Path, fmt.Sprintf("%x %o %s:%s", sum, info.Mode, info.Owner, info.Group))
	} else {
		e.fact("file:"+f.Path, "absent")
	}
	if exists && f.CreateOnly { // R-RTG-8 (Q-RTG-5): the gate owns the content of an existing file
		return false, nil
	}
	changed := !exists || !bytes.Equal(cur, want) || info.Mode != f.Mode
	if exists && e.Opt.SetOwner && (info.Owner != f.Owner || info.Group != f.Group) {
		changed = true
	}
	if !changed {
		return false, nil
	}
	action := "change"
	if !exists {
		action = "create"
	}
	fc := FileChange{Path: f.Path, Action: action, Secret: hasSecret(f)}
	if !fc.Secret {
		fc.Diff = unifiedDiff(string(cur), string(want), f.Path)
	}
	e.report.Files = append(e.report.Files, fc)
	if e.Opt.Check {
		e.report.change("would change %s", f.Path)
		if !hasSecret(f) {
			e.report.Diffs[f.Path] = fc.Diff
		}
		return true, nil
	}
	dir := path.Dir(f.Path)
	tmp, err := e.FS.WriteTemp(dir, want, f.Mode)
	if err != nil {
		return false, fail("%s: cannot write: %v", f.Path, err)
	}
	if e.Opt.SetOwner {
		if err := e.FS.Chown(tmp, f.Owner, f.Group); err != nil {
			_ = e.FS.Remove(tmp)
			return false, fail("%s: cannot set owner %s:%s: %v", f.Path, f.Owner, f.Group, err)
		}
	}
	// R-FW-3: a ruleset (any validated file) is checked on its temporary file before it replaces the live one
	if e.Opt.Validate && f.Validate != "" {
		cmd := strings.ReplaceAll(f.Validate, "%s", e.FS.Real(tmp))
		if r := e.Run.Run(ctx, Cmd{Shell: cmd}); !r.OK() {
			_ = e.FS.Remove(tmp)
			msg := strings.TrimSpace(r.Stderr + r.Stdout)
			if hasSecret(f) {
				msg = "(output not shown: the file holds the HA secret)"
			}
			return false, fail("failed to validate %s: %s", f.Path, msg)
		}
	}
	if err := e.FS.Rename(tmp, f.Path); err != nil {
		_ = e.FS.Remove(tmp)
		return false, fail("%s: cannot install: %v", f.Path, err)
	}
	e.report.change("installed %s", f.Path)
	return true, nil
}

// unifiedDiff is a small line diff for --check --diff output (the format is informative, not normative).
func unifiedDiff(a, b, name string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	// longest common subsequence
	n, m := len(al), len(bl)
	lcs := make([][]int, n+1)
	for i := range lcs {
		lcs[i] = make([]int, m+1)
	}
	for i := n - 1; i >= 0; i-- {
		for j := m - 1; j >= 0; j-- {
			if al[i] == bl[j] {
				lcs[i][j] = lcs[i+1][j+1] + 1
			} else if lcs[i+1][j] >= lcs[i][j+1] {
				lcs[i][j] = lcs[i+1][j]
			} else {
				lcs[i][j] = lcs[i][j+1]
			}
		}
	}
	var out strings.Builder
	fmt.Fprintf(&out, "--- %s\n+++ %s\n", name, name)
	i, j := 0, 0
	for i < n && j < m {
		switch {
		case al[i] == bl[j]:
			i++
			j++
		case lcs[i+1][j] >= lcs[i][j+1]:
			fmt.Fprintf(&out, "-%s\n", al[i])
			i++
		default:
			fmt.Fprintf(&out, "+%s\n", bl[j])
			j++
		}
	}
	for ; i < n; i++ {
		fmt.Fprintf(&out, "-%s\n", al[i])
	}
	for ; j < m; j++ {
		fmt.Fprintf(&out, "+%s\n", bl[j])
	}
	return out.String()
}

// wgKeys is R-APPLY-35.
func (e *Engine) wgKeys(ctx context.Context) error {
	if e.Opt.Check {
		return nil
	}
	for _, d := range []string{"/etc/dmz/wg"} {
		if err := e.FS.MkdirMode(d, 0o700); err != nil {
			return fail("cannot create %s: %v", d, err)
		}
	}
	for _, t := range e.in.Extras.Tunnels {
		dir := "/etc/dmz/wg/" + t
		if err := e.FS.MkdirMode(dir, 0o700); err != nil {
			return fail("cannot create %s: %v", dir, err)
		}
		priv, pub := dir+"/private.key", dir+"/public.key"
		if _, err := e.FS.Lstat(priv); notExist(err) {
			if err := e.wgGenKey(ctx, priv, 0o600, ""); err != nil {
				return fail("wg genkey failed for %s: %v", t, err)
			}
			e.report.change("generated the key of tunnel %s", t)
		}
		if _, err := e.FS.Lstat(pub); notExist(err) {
			if err := e.wgPubKey(ctx, priv, pub); err != nil {
				return fail("wg pubkey failed for %s: %v", t, err)
			}
		}
	}
	return nil
}

// wgGenKey runs `wg genkey` as an argument list (no shell: the path is never part of a command string, R-SEC-16) and writes the key to path with mode; group
// "" leaves the owner alone, otherwise the file's group is set when the group exists (a failure there is ignored, as `chgrp ... || true` was).
func (e *Engine) wgGenKey(ctx context.Context, path string, mode uint32, group string) error {
	return wgGenKey(ctx, e.FS, e.Run, e.Opt.SetOwner, path, mode, group)
}

func wgGenKey(ctx context.Context, fs FS, run Runner, setOwner bool, path string, mode uint32, group string) error {
	r := run.Run(ctx, Cmd{Argv: []string{"wg", "genkey"}})
	key := strings.TrimSpace(r.Stdout)
	if !r.OK() || key == "" {
		if msg := strings.TrimSpace(r.Stderr); msg != "" {
			return errors.New(msg)
		}
		return errors.New("no key was produced")
	}
	if err := fs.WriteFile(path, []byte(key+"\n"), mode); err != nil {
		return err
	}
	if group != "" && setOwner && fs.HasGroup(group) {
		_ = fs.Chown(path, "root", group)
	}
	return nil
}

// wgPubKey derives the public key of the private key file with `wg pubkey` (the key goes in on stdin) and writes it, mode 0644.
func (e *Engine) wgPubKey(ctx context.Context, priv, pub string) error {
	return wgPubKey(ctx, e.FS, e.Run, priv, pub)
}

func wgPubKey(ctx context.Context, fs FS, run Runner, priv, pub string) error {
	key, err := fs.ReadFile(priv)
	if err != nil {
		return err
	}
	r := run.Run(ctx, Cmd{Argv: []string{"wg", "pubkey"}, Stdin: string(key)})
	out := strings.TrimSpace(r.Stdout)
	if !r.OK() || out == "" {
		if msg := strings.TrimSpace(r.Stderr); msg != "" {
			return errors.New(msg)
		}
		return errors.New("no public key was produced")
	}
	return fs.WriteFile(pub, []byte(out+"\n"), 0o644)
}

// adminKeys creates the admin overlay's private keys once (mode 0640, group systemd-network, which reads them) and a public key beside each. Keys are never
// regenerated, removed or rolled back: the peer has been told the public key.
func (e *Engine) adminKeys(ctx context.Context) error {
	if e.Opt.Check {
		return nil
	}
	fixed, err := NetworkdKeyAccess(e.FS, e.Opt.SetOwner, "/etc/dmz/admin", e.in.Extras.AdminKeys) // R-APPLY-61: existing keys and their directory
	if err != nil {
		return fail("%v", err)
	}
	for _, f := range fixed {
		e.report.change("%s", f)
	}
	if len(e.in.Extras.AdminKeys) == 0 {
		return nil
	}
	done, err := EnsureAdminKeys(ctx, e.FS, e.Run, e.Opt.SetOwner)
	for _, d := range done {
		e.report.change("%s", d)
	}
	if err != nil {
		return fail("%v", err)
	}
	return nil
}

// EnsureAdminKeys makes the node's admin overlay key model.AdminKeyFile when it is missing (mode 0640; group systemd-network, which reads it, when setOwner)
// and its public key model.AdminPubFile when that is missing; an existing key is kept. R-OVL-2 (Q-OVL-1): one key for every path. A node that has the lan
// path's key of an older dmzd (model.AdminLegacyKeyFile) and no node key adopts it: the bytes are copied, so the node keeps its overlay identity and the
// peer's admin.peer.public_key stays right; the old file stays (an older rendering that a rollback puts back still finds it). It returns one line per
// key it made or adopted. The apply and `dmzctl ha peer setup`, which needs the public key before the apply (R-CLI-84), both use it.
func EnsureAdminKeys(ctx context.Context, fs FS, run Runner, setOwner bool) ([]string, error) {
	var done []string
	if err := fs.MkdirMode("/etc/dmz/admin", 0o750); err != nil {
		return nil, fmt.Errorf("cannot create /etc/dmz/admin: %v", err)
	}
	if setOwner && fs.HasGroup(networkdGroup) {
		_ = fs.Chown("/etc/dmz/admin", "root", networkdGroup)
	}
	priv, pub := model.AdminKeyFile, model.AdminPubFile
	if _, err := fs.Lstat(priv); notExist(err) {
		if old, rerr := fs.ReadFile(model.AdminLegacyKeyFile); rerr == nil && strings.TrimSpace(string(old)) != "" {
			if err := fs.WriteFile(priv, []byte(strings.TrimSpace(string(old))+"\n"), 0o640); err != nil {
				return done, fmt.Errorf("cannot write %s: %v", priv, err)
			}
			if setOwner && fs.HasGroup(networkdGroup) {
				_ = fs.Chown(priv, "root", networkdGroup)
			}
			done = append(done, fmt.Sprintf("adopted the lan path's key %s as the node's admin overlay key %s (R-OVL-2: one key for every path; the identity is unchanged)",
				model.AdminLegacyKeyFile, priv))
		} else {
			if err := wgGenKey(ctx, fs, run, setOwner, priv, 0o640, networkdGroup); err != nil {
				return done, fmt.Errorf("wg genkey failed for %s: %v", priv, err)
			}
			done = append(done, "generated the admin overlay key "+priv)
		}
	}
	if _, err := fs.Lstat(pub); notExist(err) {
		if err := wgPubKey(ctx, fs, run, priv, pub); err != nil {
			return done, fmt.Errorf("wg pubkey failed for %s: %v", priv, err)
		}
	}
	return done, nil
}

// linkOverlayKey copies the pair key to the file networkd reads (0640, group systemd-network): the pair key is the WireGuard key of the link-local overlay
// (Q-HA-9) and stays 0600 root where it is. The copy follows the source, so a re-keyed pair is picked up. R-APPLY-61: every apply also puts the directory
// (0750 root:systemd-network) and the key's mode and owner right, whether or not the bytes changed, and reports what it corrected (report-80).
func (e *Engine) linkOverlayKey() error {
	if e.Opt.Check {
		return nil
	}
	src, err := e.FS.ReadFile(e.in.Extras.LinkOverlayKey)
	if err != nil {
		return fail("cannot read the pair key %s: %v", e.in.Extras.LinkOverlayKey, err)
	}
	dst := model.LinkOverlayKeyFile
	fixed, err := NetworkdKeyAccess(e.FS, e.Opt.SetOwner, "/etc/dmz/ha", nil)
	if err != nil {
		return fail("%v", err)
	}
	if have, err := e.FS.ReadFile(dst); err != nil || string(have) != string(src) {
		if err := e.FS.WriteFile(dst, src, 0o640); err != nil {
			return fail("cannot write %s: %v", dst, err)
		}
		e.report.change("wrote the link-local overlay key %s", dst)
	}
	more, err := NetworkdKeyAccess(e.FS, e.Opt.SetOwner, "", []string{dst})
	if err != nil {
		return fail("%v", err)
	}
	for _, f := range append(fixed, more...) {
		e.report.change("%s", f)
	}
	return nil
}

// networkdGroup is the group systemd-networkd runs as: it reads the WireGuard key files of the overlays (R-APPLY-61).
const networkdGroup = "systemd-network"

// NetworkdKeyAccess is R-APPLY-61: systemd-networkd (user systemd-network) must be able to read the WireGuard private keys it is given (the HA overlay's
// /etc/dmz/ha/wgha0.key, the admin overlay's /etc/dmz/admin/*.key). dir (when not "") is made 0750 root:systemd-network, each existing key in keys 0640
// root:systemd-network; the owner only with setOwner and when the host has the group, as everywhere in the apply. A missing directory is created (not a
// correction); a missing key or a symlink is left alone. It returns one line per correction, for the apply's report. Only these paths are touched: the
// other secret files in the directory stay 0600 root.
func NetworkdKeyAccess(fs FS, setOwner bool, dir string, keys []string) ([]string, error) {
	var out []string
	owner := setOwner && fs.HasGroup(networkdGroup)
	fix := func(p string, mode uint32, what string) {
		fi, err := fs.Lstat(p)
		if err != nil || fi.IsLink {
			return
		}
		if fi.Mode != mode {
			if err := fs.Chmod(p, mode); err == nil {
				out = append(out, fmt.Sprintf("corrected the mode of %s %s from %04o to %04o (networkd reads the key as %s)", what, p, fi.Mode, mode, networkdGroup))
			}
		}
		if owner && (fi.Owner != "root" || fi.Group != networkdGroup) {
			if err := fs.Chown(p, "root", networkdGroup); err == nil {
				out = append(out, fmt.Sprintf("corrected the owner of %s %s from %s:%s to root:%s", what, p, fi.Owner, fi.Group, networkdGroup))
			}
		}
	}
	if dir != "" {
		if _, err := fs.Lstat(dir); notExist(err) {
			if err := fs.MkdirMode(dir, 0o750); err != nil {
				return out, fmt.Errorf("cannot create %s: %v", dir, err)
			}
			if owner {
				_ = fs.Chown(dir, "root", networkdGroup)
			}
		} else {
			fix(dir, 0o750, "the key directory")
		}
	}
	for _, k := range keys {
		fix(k, 0o640, "the key")
	}
	return out, nil
}

// consoleKey is R-APPLY-36: the dnsdist console key, created once.
func (e *Engine) consoleKey(ctx context.Context) error {
	if _, err := e.FS.Lstat("/etc/dmz/dns-console.key"); err == nil {
		return nil
	}
	script := "mkdir -p " + e.FS.Real("/etc/dmz") + " && umask 077 && openssl rand -base64 32 > " + e.FS.Real("/etc/dmz/dns-console.key")
	if r := e.Run.Run(ctx, Cmd{Shell: script}); !r.OK() {
		return fail("cannot create the dnsdist console key: %s", strings.TrimSpace(r.Stderr))
	}
	e.report.change("created /etc/dmz/dns-console.key")
	// dnsdist.conf opens the console only if the key exists when dnsdist starts: one that is running now has none, and the reload that follows would be refused
	e.notify("restart dnsdist")
	return nil
}

// birdLink is R-APPLY-38.
func (e *Engine) birdLink() error {
	b := e.in.Extras.BirdConfigFile
	main := e.family().BirdMainFile() // R-APPLY-3: /etc/bird.conf; Debian's BIRD reads /etc/bird/bird.conf
	if b == main {
		return nil
	}
	if _, err := e.FS.Lstat(b); err != nil {
		return nil
	}
	if t, err := e.FS.Readlink(main); err == nil && t == b {
		return nil
	}
	if e.Opt.Check {
		e.report.change("would link %s to %s", main, b)
		return nil
	}
	if fi, err := e.FS.Lstat(main); err == nil {
		if !fi.IsLink && !fi.IsDir {
			if _, err := e.FS.Lstat(main + ".dmz-orig"); notExist(err) {
				data, _ := e.FS.ReadFile(main)
				if err := e.FS.WriteFile(main+".dmz-orig", data, fi.Mode); err != nil {
					return fail("cannot back up %s: %v", main, err)
				}
			}
		}
		if err := e.FS.Remove(main); err != nil {
			return fail("cannot replace %s: %v", main, err)
		}
	}
	// R-BGP-5: /etc/bird.conf points at bird.config_file
	if err := e.FS.Symlink(b, main); err != nil {
		return fail("cannot link %s: %v", main, err)
	}
	e.report.change("linked %s to %s", main, b)
	e.notify("reload bird")
	return nil
}

// nativeBirdConf is the main file dmzd renders for a native BIRD (R-RTG-11).
const nativeBirdConf = "/etc/bird/dmz-bird.conf"

// birdNativeOff is R-BGP-2 (Q-RTG-6, report-91): when /etc/bird.conf is a link to dmzd's native main file and the document no longer asks for BIRD
// (no routing:, no bird: block with a config_file), dmzd owns the unit it enabled: stop and disable bird.service, remove the link and restore
// /etc/bird.conf.dmz-orig when it exists. An operator's BIRD (a regular /etc/bird.conf, or a link to another file) is never touched.
func (e *Engine) birdNativeOff(ctx context.Context) error {
	if e.in.Extras.BirdConfigFile != "" {
		return nil
	}
	main := e.family().BirdMainFile()
	if t, err := e.FS.Readlink(main); err != nil || t != nativeBirdConf {
		return nil
	}
	if e.Opt.Check {
		e.report.change("would stop and disable bird.service and remove the %s link (routing is no longer used)", main)
		return nil
	}
	if e.live() {
		r := e.run(ctx, "systemctl", "disable", "--now", "bird.service")
		if !r.OK() && !strings.Contains(r.Stderr, "not found") && !strings.Contains(r.Stderr, "not loaded") && !strings.Contains(r.Stderr, "does not exist") {
			return fail("cannot stop bird.service: %s", strings.TrimSpace(r.Stderr))
		}
		// a unit that had already failed stays "failed" after disable --now: AL-BOOT-4 and `systemctl --failed` would go on naming it (rig-fed-1a, run 1171)
		e.run(ctx, "systemctl", "reset-failed", "bird.service")
	}
	if err := e.FS.Remove(main); err != nil {
		return fail("cannot remove the %s link: %v", main, err)
	}
	if fi, err := e.FS.Lstat(main + ".dmz-orig"); err == nil {
		data, _ := e.FS.ReadFile(main + ".dmz-orig")
		if err := e.FS.WriteFile(main, data, fi.Mode); err != nil {
			return fail("cannot restore %s: %v", main, err)
		}
		if err := e.FS.Remove(main + ".dmz-orig"); err != nil {
			return fail("cannot remove %s.dmz-orig: %v", main, err)
		}
	}
	e.report.change("stopped and disabled bird.service, removed the %s link (routing is no longer used)", main)
	return nil
}

// freePort53 is R-APPLY-39. The paths are not prefixed by the root.
func (e *Engine) freePort53(ctx context.Context) {
	script := `ss -H -lun | grep -Eq '127\.0\.0\.5[34](%lo)?:53' || exit 0
mkdir -p /etc/systemd/resolved.conf.d
printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/dmz-nostub.conf
if [ -s /run/systemd/resolve/resolv.conf ]; then
  cp /run/systemd/resolve/resolv.conf /etc/resolv.conf.dmz-new && mv -f /etc/resolv.conf.dmz-new /etc/resolv.conf
fi
systemctl restart systemd-resolved.service
echo freed
`
	if r := e.sh(ctx, script); strings.Contains(r.Stdout, "freed") {
		e.report.change("freed port 53 from systemd-resolved")
	}
}
