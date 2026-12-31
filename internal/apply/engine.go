// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"fmt"
	"io"
	"net/netip"
	"path"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// Engine applies a plan. Create it with New and call Apply once.
type Engine struct {
	Opt Options
	FS  FS
	Run Runner
	Out io.Writer // messages; nil discards
	// LockHeld says the caller (the Manager) already holds the apply lock (R-APPLY-54); the engine then does not take it.
	LockHeld bool

	in             Input
	released       []string // R-NET-13: unused NICs whose address from dmzd's previous configuration goes after the networkd reload
	report         Report
	notified       map[string]bool
	holdLoaded     bool // step 7 loaded the hold ruleset in this run
	vpnPend        []string
	secret         string
	haHeld         string // R-APPLY-10: the missing pair secrets ("" = none); the ha component is not converged
	stale          []string
	dropped        bool // R-APPLY-15 dropped at least one device
	droppedNames   []string
	overlayDropped bool   // report-13: the link-local overlay device was deleted (networkd recreates it)
	mgmtSrc        string // R-APPLY-66: the local address of the management session (`prefsrc` of the route to the client), "" when unknown

	sysctlRestore, sysctlLater []string            // Q-CFG-4 step 6
	unusedRan                  bool                // R-NET-13 looked at the NICs this run
	wanBefore                  map[netip.Addr]bool // R-NET-15: the WAN's addresses before the network step; nil when nothing is announced

	// Announce sends the gratuitous ARP of R-NET-15; nil is garp.Announce over garp.Send (tests replace it).
	Announce func(ctx context.Context, dev string, addrs []netip.Addr) []error
}

// Report says what the apply changed (or, in check mode, would change).
type Report struct {
	Changes []string          `json:"changes"` // one line per change, in order
	Diffs   map[string]string `json:"diffs,omitempty"`

	// The same, structured (R-APPLY-50): what a plan shows.
	Files    []FileChange    `json:"files"`
	Handlers []string        `json:"handlers"` // the handlers that run (in check mode: would run), in order
	Services []ServiceChange `json:"services"`
	Drops    []LinkDrop      `json:"drops"`
	Blocked  []string        `json:"blocked"`          // drops refused because they would cut the management session (R-APPLY-16)
	Packages []string        `json:"packages"`         // to install
	Removed  []string        `json:"removed"`          // stale files removed
	Sysctl   []string        `json:"sysctl,omitempty"` // Q-CFG-4: kernel values restored, recorded or applied late
	// NonFatal are errors that do not fail the apply and change nothing (R-NET-13: a NIC outside dmzd's control). Clients print them.
	NonFatal []string `json:"non_fatal,omitempty"`

	facts map[string]string
}

// FileChange is one file the apply installs: Action is "create" or "change". Secret files carry no diff.
type FileChange struct {
	Path   string `json:"path"`
	Action string `json:"action"`
	Diff   string `json:"diff,omitempty"`
	Secret bool   `json:"secret,omitempty"`
}

// ServiceChange is one unit action: enable, disable, start, stop.
type ServiceChange struct {
	Name   string `json:"name"`
	Action string `json:"action"`
}

// LinkDrop is a virtual link deleted, with the reason of R-APPLY-15.
type LinkDrop struct {
	Name string `json:"name"`
	Why  string `json:"why"`
}

// fact records an observed fact the diff read; the plan hash covers exactly these (Q-APPLY-5).
func (e *Engine) fact(key, val string) {
	if e.report.facts == nil {
		e.report.facts = map[string]string{}
	}
	e.report.facts[key] = val
}

func (r *Report) change(format string, a ...any) {
	r.Changes = append(r.Changes, fmt.Sprintf(format, a...))
}

// Error is a failed apply: the message Ansible would fail with.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func fail(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// New prepares an engine for one apply.
func New(opt Options, fs FS, run Runner, in Input, out io.Writer) *Engine {
	if out == nil {
		out = io.Discard
	}
	return &Engine{Opt: opt, FS: fs, Run: run, Out: out, in: in, notified: map[string]bool{}, report: Report{Diffs: map[string]string{}}}
}

func (e *Engine) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// run executes a command.
func (e *Engine) run(ctx context.Context, argv ...string) Result {
	return e.Run.Run(ctx, Cmd{Argv: argv})
}
func (e *Engine) sh(ctx context.Context, script string) Result {
	return e.Run.Run(ctx, Cmd{Shell: script})
}

// selected reports whether a step with these tags runs under the --tags selection (R-APPLY-46).
func (e *Engine) selected(tags ...string) bool {
	if len(e.Opt.Tags) == 0 {
		return true
	}
	for _, t := range tags {
		if t == "always" {
			return true
		}
		for _, s := range e.Opt.Tags {
			if s == t {
				return true
			}
		}
	}
	return false
}

func (e *Engine) services() bool { return e.Opt.ManageServices }
func (e *Engine) live() bool     { return e.Opt.ManageServices && !e.Opt.Check }

// knownComponents are the components of R-APPLY-5; any other is "other".
var knownComponents = map[string]bool{"hold": true, "system": true, "network": true, "firewall": true, "dhcp": true, "dns": true, "time": true, "bird": true, "vpn": true, "ha": true}

// runtimeDirs are created before any component (R-APPLY-12).
var runtimeDirs = []string{"/etc/bird", "/etc/keepalived", "/etc/conntrackd", "/usr/lib/dmz/ha", "/etc/dmz/vpn"}

// privateRuntimeDirs are created 0700 in the same step. /var/lib/dmz/ha holds the persistent hold (R-HA-59), which keepalived's
// track_file dmz_held reads: with the directory missing keepalived 2.4 hangs in -t and dumps core at start (report-183). The package's
// tmpfiles creates it too; the apply does not rely on that.
var privateRuntimeDirs = []string{"/var/lib/dmz/ha"}

// Apply runs the steps of R-APPLY-11. It stops at the first failure (R-APPLY-28); nothing is rolled back.
func (e *Engine) Apply(ctx context.Context) (*Report, error) {
	if !e.LockHeld && !e.Opt.Check { // R-APPLY-54: the whole run holds the apply lock; a check run changes nothing
		release, err := e.FS.Lock(LockPath, false)
		if err != nil {
			return &e.report, err
		}
		defer release()
	}
	err := e.apply(ctx)
	return &e.report, err
}

func (e *Engine) apply(ctx context.Context) error {
	// 1 platform
	if e.Opt.ManagePackages && distro.ByOSFamily(e.Opt.OSFamily) == nil { // R-APPLY-3
		return fail("dmz supports Arch Linux, Fedora and Debian only (set dmz_manage_packages=false to skip this check).")
	}
	// 2 secrets (render is the caller's), stale
	if err := e.checkSecrets(); err != nil {
		return err
	}
	e.unusedRan = e.unusedNICs(ctx) // R-NET-13: before the stale files, so the plan holds the files of the NICs the configuration does not name
	e.stale = e.computeStale()
	e.removeStaleKeaOverlayDropin(ctx) // report-14: before anything can restart Kea (the try-restart of step 13 and the start at step 16), not at step 24
	// 3 packages (with a --tags selection only when named)
	if e.Opt.ManagePackages && (len(e.Opt.Tags) == 0 || e.tagNamed("packages")) {
		if err := e.packages(ctx); err != nil {
			return err
		}
	}
	// 5 runtime directories
	for _, d := range runtimeDirs {
		if e.Opt.Check {
			continue
		}
		if _, err := e.FS.Lstat(d); notExist(err) {
			if err := e.FS.MkdirAll(d); err != nil {
				return fail("cannot create %s: %v", d, err)
			}
		}
	}
	for _, d := range privateRuntimeDirs {
		if e.Opt.Check {
			continue
		}
		if _, err := e.FS.Lstat(d); notExist(err) {
			if err := e.FS.MkdirMode(d, 0o700); err != nil {
				return fail("cannot create %s: %v", d, err)
			}
		}
	}
	// 6 hold
	if e.selected("firewall", "network") {
		if err := e.converge(ctx, "hold"); err != nil {
			return err
		}
		// R-FW-8: the hold is installed before sysctl and network files and loaded when no table inet dmz exists
		// 7 load the hold ruleset when inet dmz is absent
		if e.live() {
			r := e.run(ctx, "nft", "list", "table", "inet", "dmz")
			e.fact("table:inet dmz", fmt.Sprint(r.OK()))
			if !r.OK() {
				if r := e.run(ctx, "nft", "-f", "/etc/dmz/nftables.hold"); !r.OK() {
					return fail("nft -f /etc/dmz/nftables.hold failed: %s", strings.TrimSpace(r.Stderr))
				}
				e.report.change("loaded the hold ruleset")
				e.holdLoaded = true
			}
		}
	}
	// 8 network manager conflict
	if e.selected("network") && e.services() {
		if err := e.networkPrep(ctx); err != nil {
			return err
		}
	}
	// 9 virtual links
	if e.selected("network") && e.services() {
		if err := e.virtualLinks(ctx); err != nil {
			return err
		}
	}
	// 10, 11 system and network
	if e.selected("network") {
		e.removeStaleUnusedNICFiles() // report-135: before the reload that makes the new links
		e.wanBeforeStep(ctx)          // R-NET-15: which WAN addresses are new
		e.sysctlPrepare(ctx)
		for _, c := range []string{"system", "network"} {
			if err := e.converge(ctx, c); err != nil {
				return err
			}
		}
		if err := e.flush(ctx); err != nil {
			return err
		}
		e.sysctlRestoreStep(ctx)
		// 12, 13 wait for recreated links, try-restart. A dropped link comes back only when networkd reads its files again, and the reload
		// that does that comes at step 14: reload now, or the wait can only fail (the he-wan0 tunnel of rig-sa, run 62: dropped at 21:18:29,
		// back at 21:18:49, after the 21 s wait had given up)
		if e.live() && e.dropped {
			e.run(ctx, "networkctl", "reload")
			if err := e.waitLinks(ctx); err != nil {
				return err
			}
			// R-APPLY-19: keepalived and conntrackd only when a dropped link is one they bind; restarting the active node's keepalived
			// moves the VIPs and restarting conntrackd empties the sync state (report-26, run 646)
			units := []string{e.family().Unit("kea-dhcp4.service"), "knot-resolver.service", "dnsdist.service"}
			if e.family().DnsForwardOnly { // R-DNS-31: there is no Knot Resolver unit
				units = []string{e.family().Unit("kea-dhcp4.service"), "dnsdist.service"}
			}
			if e.droppedHAInterface() {
				units = append(units, e.electorUnit(), "conntrackd.service")
			}
			e.run(ctx, append([]string{"systemctl", "try-restart"}, units...)...)
			e.report.change("try-restart of the services that hold sockets on a recreated link")
		}
		// 14 systemd-networkd
		if e.services() {
			// R-APPLY-20: enabled and started, not restarted when running
			if err := e.convergeUnit(ctx, "systemd-networkd.service", true, "started"); err != nil {
				return err
			}
		}
		// R-APPLY-18: a virtual link new in this apply is made by networkd after the reload, a moment later; the steps after this one bind it,
		// and kea-dhcp4 -t refuses an interface that does not exist yet (rig-1 run 1421, a first VLAN with DHCP). Wait for it here, after
		// networkd is started (a first apply starts it at step 14). A link that exists answers at the first look.
		if e.live() && !e.dropped && e.services() {
			if err := e.waitLinks(ctx); err != nil {
				return err
			}
		}
	}
	if e.selected("network") {
		e.sysctlLaterStep(ctx) // Q-CFG-4: per-interface keys of links that appeared after the first sysctl --system
		e.overlayEndpointStep(ctx)
		e.wanAnnounceStep(ctx) // R-NET-15: after networkd has added them
	}
	// 15 link-name preflight
	if e.services() && e.selected("network", "firewall", "dhcp", "dns", "time", "vpn", "ha") && !(len(e.Opt.Tags) > 0 && onlyTag(e.Opt.Tags, "bird")) {
		if err := e.linkPreflight(ctx); err != nil {
			return err
		}
	}
	// R-APPLY-13, report-94: the hold is only the stopgap. When the main ruleset file is already current (a dead-man or an operator flushed the
	// table, the files stayed) nothing else would load it, and the box would keep the hold until the next boot.
	if e.holdLoaded && e.selected("firewall") {
		e.notify("reload nftables")
	}
	// 16 to 21
	// R-APPLY-34: units started component by component, each after its flush
	for _, c := range []string{"firewall", "dhcp", "dns", "time", "bird", "vpn", "ha", "logging"} {
		if c == "ha" && e.haHeld != "" { // R-APPLY-10: held, the files and units are left as they are
			continue
		}
		if e.selected(c) {
			if err := e.converge(ctx, c); err != nil {
				return err
			}
		}
	}
	// R-HA-11, R-V6-12, R-APPLY-22: the role runs ipv6.sh once more after every apply
	// 22 replay the VRRP state to ipv6.sh
	if e.live() && e.haHeld == "" && e.in.Extras.HAIPv6 && e.selected("ha", "network") {
		e.sh(ctx, `[ -x /usr/lib/dmz/ha/ipv6.sh ] && [ -s /run/dmz/ha.state ] && /usr/lib/dmz/ha/ipv6.sh "$(cat /run/dmz/ha.state)" || true`)
	}
	// 22b Q-HA-6: hand the current VRRP state to the site peers (dmz-vpn reads /run/dmz/ha.state on every reload)
	if e.live() && e.haHeld == "" && e.selected("ha", "vpn") {
		for _, ns := range e.in.Extras.HASiteNS {
			e.sh(ctx, `[ -s /run/dmz/ha.state ] && systemctl --no-block reload dmz-vpn@`+ns+`.service || true`)
		}
	}
	// 23 other
	if err := e.converge(ctx, "other"); err != nil {
		return err
	}
	// 24 stale (R-BGP-2: the native BIRD goes first, then its files)
	if e.selected("bird") {
		if err := e.birdNativeOff(ctx); err != nil {
			return err
		}
	}
	if err := e.removeStale(ctx); err != nil {
		return err
	}
	// 25 resolv.conf
	if e.Opt.ManageResolvConf && e.selected("network", "dns") {
		if err := e.finalize(ctx); err != nil {
			return err
		}
	}
	// 26 final flush
	return e.flush(ctx)
}

func onlyTag(tags []string, t string) bool {
	for _, x := range tags {
		if x != t {
			return false
		}
	}
	return len(tags) > 0
}

// tagNamed reports that the selection names the tag (packages and tools run only then).
func (e *Engine) tagNamed(t string) bool {
	for _, s := range e.Opt.Tags {
		if s == t {
			return true
		}
	}
	return false
}

// packages is R-APPLY-43: the plan names packages the Arch way, the family of the host (internal/distro) says how to ask and install, and its own names.
func (e *Engine) packages(ctx context.Context) error {
	wanted := []string{"nftables", "iproute2", "python-yaml"}
	for _, p := range e.in.Plan.Packages {
		dup := false
		for _, w := range wanted {
			if w == p {
				dup = true
			}
		}
		if !dup {
			wanted = append(wanted, p)
		}
	}
	fam := e.family()
	wanted = fam.Names(wanted)
	pm := fam.PM
	r := e.run(ctx, pm.MissingArgv(wanted)...)
	if r.Err != nil || !pm.QueryOK(r.Code, r.Stderr) {
		return fail("%s failed: %s", pm.QueryLabel, strings.TrimSpace(r.Stderr))
	}
	missing := pm.ParseMissing(r.Stdout)
	if len(missing) == 0 {
		return nil
	}
	if e.Opt.Check {
		e.report.change("would install: %s", strings.Join(missing, " "))
		e.report.Packages = missing
		e.fact("missing-packages", strings.Join(missing, " "))
		return nil
	}
	if e.Opt.NoInstall { // R-APPLY-64: before anything changes (step 3 is the first that writes)
		return fail("this configuration needs packages that are not installed: %s. dmzd installs no package (R-APPLY-64): run `dmzctl apply` on the box, which installs them first, or install them yourself (%s)",
			strings.Join(missing, " "), strings.Join(pm.InstallArgv(missing), " "))
	}
	if r := e.run(ctx, pm.InstallArgv(missing)...); !r.OK() {
		return fail("%s failed: %s", pm.InstallLabel, strings.TrimSpace(r.Stderr))
	}
	e.report.change("installed packages: %s", strings.Join(missing, " "))
	e.report.Packages = missing
	return nil
}

// networkPrep is R-APPLY-14.
func (e *Engine) networkPrep(ctx context.Context) error {
	conflict := false
	if r := e.run(ctx, "systemctl", "is-active", "NetworkManager.service"); strings.TrimSpace(r.Stdout) == "active" {
		conflict = true
	}
	if r := e.run(ctx, "systemctl", "list-units", "--state=active", "--no-legend", "--plain", "netctl@*.service", "netctl-auto@*.service"); strings.TrimSpace(r.Stdout) != "" {
		conflict = true
	}
	if conflict {
		// R-NET-11: refuse before any network file is installed
		return fail("Another network manager is active (NetworkManager.service or netctl). It would fight systemd-networkd over the same links. Stop and disable it first (systemctl disable --now NetworkManager), then re-run.")
	}
	return nil
}

// computeStale is R-APPLY-41: paths matching an owned glob that are files or symlinks, not backups, and not in the plan.
func (e *Engine) computeStale() []string {
	keep := map[string]bool{}
	for _, f := range e.in.Plan.Files {
		keep[f.Path] = true
	}
	globs := e.in.Plan.AllOwned()
	// Q-APPLY-8 (4): the VPN unit template is owned, so it goes when the last namespace does.
	globs = append(globs, "/etc/systemd/system/dmz-vpn@.service")
	// F-1 (R-NET-12): the shaping files are known to the engine, so that removing `wan.shaping` from the document removes the shaper too.
	globs = append(globs, "/etc/systemd/system/dmz-shaping.service", "/etc/systemd/system/dmz-shaping-sample.*", paths.ShapingScript)
	if e.unusedRan { // R-NET-13: a NIC the configuration names now, or that is gone, loses its file; a run that did not look keeps them
		globs = append(globs, unusedGlob)
	}
	found := map[string]bool{}
	for _, g := range globs {
		m, _ := e.FS.Glob(g)
		for _, p := range m {
			if strings.HasPrefix(path.Base(p), ".") && !strings.HasPrefix(path.Base(g), ".") {
				continue
			}
			fi, err := e.FS.Lstat(p)
			if err != nil || fi.IsDir || strings.HasSuffix(p, "~") || keep[p] {
				continue
			}
			if !e.unusedRan && strings.HasPrefix(p, UnusedNICPrefix) { // R-NET-13: the network glob covers them, but a run that did not look keeps them
				continue
			}
			found[p] = true
		}
	}
	out := make([]string, 0, len(found))
	for p := range found {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

var vpnJSON = regexp.MustCompile(`^/etc/dmz/vpn/[^/]+[.]json$`)

// removeStaleKeaOverlayDropin removes a leftover Kea overlay drop-in now (and reloads systemd), not with the other stale files at step 24: Kea restarts at step 16,
// and a drop-in that waits 60 s for an inner address wgha0 no longer has would fail that restart (report-14, rig runs 323 to 345). Only when the document did not render it.
func (e *Engine) removeStaleKeaOverlayDropin(ctx context.Context) {
	keep := e.in.Plan.File(paths.KeaOverlayDropin) != nil
	var rest []string
	found := false
	for _, p := range e.stale {
		if p == paths.KeaOverlayDropin && !keep {
			found = true
			continue
		}
		rest = append(rest, p)
	}
	if !found {
		return
	}
	e.stale = rest
	e.report.Removed = append(e.report.Removed, paths.KeaOverlayDropin)
	if e.Opt.Check {
		e.report.change("would remove %s", paths.KeaOverlayDropin)
		return
	}
	if err := e.FS.Remove(paths.KeaOverlayDropin); err != nil && !notExist(err) {
		e.report.change("cannot remove %s: %v", paths.KeaOverlayDropin, err)
		return
	}
	e.report.change("removed %s", paths.KeaOverlayDropin)
	if e.live() {
		e.run(ctx, "systemctl", "daemon-reload")
	}
}

// removeStaleUnusedNICFiles removes the unused-NIC file of a NIC the configuration names now (or that is gone) at the network step, not with the other
// stale files at step 24 (R-NET-13, report-135). The file sorts first and says Unmanaged=yes: left until step 24, it is still there at the reload of steps
// 12 to 14, so networkd keeps the NIC unmanaged, never makes a VLAN the configuration now puts on it, and the link wait fails the apply (rig-1 runs 1655,
// 1663: "the virtual link v10 did not come up"). The removal queues the networkd reload, which the handler flush of the same step runs.
func (e *Engine) removeStaleUnusedNICFiles() {
	var rest []string
	for _, p := range e.stale {
		if !strings.HasPrefix(p, UnusedNICPrefix) {
			rest = append(rest, p)
			continue
		}
		e.report.Removed = append(e.report.Removed, p)
		if e.Opt.Check {
			e.report.change("would remove %s", p)
			continue
		}
		if err := e.FS.Remove(p); err != nil && !notExist(err) {
			e.report.change("cannot remove %s: %v", p, err)
			rest = append(rest, p) // step 24 tries again
			continue
		}
		e.report.change("removed %s", p)
		e.notify("reload networkd")
	}
	e.stale = rest
}

// removeStale is R-APPLY-42, with the fixes of Q-APPLY-8 (2): a removed network, sysctl or unit file is acted on, not only daemon-reload.
func (e *Engine) removeStale(ctx context.Context) error {
	var gone []string
	for _, p := range e.stale {
		if vpnJSON.MatchString(p) {
			gone = append(gone, strings.TrimSuffix(path.Base(p), ".json"))
		}
	}
	for _, ns := range gone {
		if e.live() {
			r := e.run(ctx, "systemctl", "disable", "--now", "dmz-vpn@"+ns+".service")
			if !r.OK() && !strings.Contains(r.Stderr, "not found") && !strings.Contains(r.Stderr, "not loaded") && !strings.Contains(r.Stderr, "does not exist") {
				return fail("cannot stop dmz-vpn@%s.service: %s", ns, strings.TrimSpace(r.Stderr))
			}
		}
		e.report.change("stopped and disabled dmz-vpn@%s.service", ns)
	}
	for _, p := range e.stale {
		e.report.Removed = append(e.report.Removed, p)
		e.fact("stale:"+p, "present")
		if p == paths.ShapingScript && e.live() && !e.Opt.Check { // R-NET-12: take the qdiscs and the IFB device off before the script goes
			e.run(ctx, p, "down")
		}
		// units: stop and disable before the file goes
		if strings.HasPrefix(p, "/etc/systemd/system/") && (strings.HasSuffix(p, ".timer") || strings.HasSuffix(p, ".service")) && !strings.Contains(path.Base(p), "@.") {
			if e.live() {
				e.run(ctx, "systemctl", "disable", "--now", path.Base(p))
			}
		}
		if e.Opt.Check {
			e.report.change("would remove %s", p)
		} else {
			if err := e.FS.Remove(p); err != nil && !notExist(err) {
				return fail("cannot remove %s: %v", p, err)
			}
			e.report.change("removed %s", p)
		}
		e.notify("daemon-reload")
		switch {
		case strings.HasPrefix(p, "/etc/systemd/network/"):
			e.notify("reload networkd")
		case strings.HasPrefix(p, "/etc/sysctl.d/"):
			e.notify("reload sysctl")
		}
	}
	return nil
}

var _ = plan.Handlers

// droppedHAInterface reports that a device dropped in step 9 is one keepalived or conntrackd binds (Extras.HAInterfaces).
// electorUnit is the unit that holds the VIPs: keepalived, or the guard where the plan disables keepalived (split-ha, R-SPLIT-11: its
// heartbeat sockets are bound to the recreated link). try-restart never starts a unit that is not running.
func (e *Engine) electorUnit() string {
	if e.in.Plan != nil {
		for _, s := range e.in.Plan.Services {
			if s.Name == "keepalived.service" && !s.Enabled {
				return "dmz-ha-guard.service"
			}
		}
	}
	return "keepalived.service"
}

func (e *Engine) droppedHAInterface() bool {
	for _, d := range e.droppedNames {
		for _, n := range e.in.Extras.HAInterfaces {
			if d == n {
				return true
			}
		}
	}
	return false
}

// InstallPackages is the package step alone (R-APPLY-43), for `dmzctl apply` before it hands the apply to the daemon, which installs none
// (R-APPLY-64). It returns the packages it installed.
func InstallPackages(ctx context.Context, opt Options, run Runner, p *plan.Plan, out io.Writer) ([]string, error) {
	opt.NoInstall = false
	e := New(opt, nil, run, Input{Plan: p}, out)
	if err := e.packages(ctx); err != nil {
		return nil, err
	}
	return e.report.Packages, nil
}

// family is the distribution family the apply runs as (R-APPLY-3): the one of Options.OSFamily, Arch when it names none (a platform check that
// passed has a family; check mode and the tests may not).
func (e *Engine) family() *distro.Family {
	if f := distro.ByOSFamily(e.Opt.OSFamily); f != nil {
		return f
	}
	return distro.Arch
}
