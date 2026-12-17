// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// handlerOrder is the table of R-APPLY-29: a flush runs each notified handler once, in this order, not in notification order.
var handlerOrder = []string{
	"daemon-reload", "set hostname", "reload apparmor", "reload sysctl", "reload networkd", "reload nftables", "restart publish", "reload publish", "restart dmz-nic-tune", "apply shaping", "restart kea", "restart knot-resolver",
	"restart dnsdist", "reload dnsdist", "restart dmz-dnsnames", "reload dmz-dnsnames", "restart keepalived", "reload keepalived", "reload dmz-ha-guard", "restart dmz-ha-guard", "restart dhcpcd-wan",
	"restart conntrackd", "restart journald@dmz-dns", "reload bird", "reload vpn namespaces", "restart strongswan", "reload swanctl", "restart chrony", "update ddns", "restart vector",
}

// apparmorReload loads again each distribution profile whose local file dmzd writes (R-SEC-50). Nothing where AppArmor is off or not installed.
const apparmorReload = `command -v apparmor_parser >/dev/null 2>&1 || exit 0
aa-enabled -q 2>/dev/null || exit 0
for p in usr.sbin.kea-dhcp4 usr.sbin.chronyd; do
  [ -e /etc/apparmor.d/local/$p ] && [ -e /etc/apparmor.d/$p ] || continue
  apparmor_parser -r -W /etc/apparmor.d/$p || exit 1
done
`

// dnsdistDiagnostics is what is printed when dnsdist does not start (R-APPLY-29 row 8, R-APPLY-32).
const dnsdistDiagnostics = `systemctl status --no-pager -l dnsdist.service | tail -20
journalctl --namespace='*' -u dnsdist.service -n 30 --no-pager
ss -lunp | grep ':53 ' || true
ls -ld /etc/dmz /etc/dmz/dns-*
runuser -u dnsdist -- dnsdist --check-config 2>&1 | tail -20
`

func (e *Engine) diagnose(ctx context.Context) {
	r := e.sh(ctx, dnsdistDiagnostics)
	e.say("%s", strings.TrimRight(r.Stdout, "\n"))
}

// flush runs the notified handlers and forgets them (12.5). Without manage services nothing runs; in check mode only unit handlers report.
func (e *Engine) flush(ctx context.Context) error {
	pending := e.notified
	e.notified = map[string]bool{}
	if pending["restart dnsdist"] { // a restart has read the data; its console is not open the moment the restart returns
		delete(pending, "reload dnsdist")
	}
	if pending["restart publish"] { // the restart reads the new configuration
		delete(pending, "reload publish")
	}
	if !e.services() {
		return nil
	}
	for _, h := range handlerOrder {
		if !pending[h] {
			continue
		}
		e.report.Handlers = append(e.report.Handlers, h)
		if e.Opt.Check {
			e.report.change("handler %s (not run in check mode)", h)
			continue
		}
		if err := e.handler(ctx, h); err != nil {
			return err
		}
		e.report.change("handler %s", h)
	}
	return nil
}

// R-APPLY-29, R-APPLY-31: these actions are the contract, not the plan's descriptions
func (e *Engine) handler(ctx context.Context, name string) error {
	simple := map[string][]string{
		"daemon-reload": {"systemctl", "daemon-reload"},
		// report-48: only dmzd's own file. `sysctl --system` re-applies every file, and from dmzd.service's private mount namespace the kernel refuses
		// Arch's own coredump pipe (kernel.core_pattern, 50-coredump.conf: Invalid argument), which failed every daemon apply that touched sysctl
		"reload sysctl": {"sysctl", "-e", "-p", "/etc/sysctl.d/90-dmz.conf"},
		// R-APPLY-48: networkd files applied by networkctl reload; netlink only reads
		"reload networkd": {"networkctl", "reload"},
		// R-FW-4: nft -f /etc/nftables.conf, not systemctl reload
		"reload nftables":      {"nft", "-f", "/etc/nftables.conf"},
		"restart dmz-nic-tune": {"systemctl", "restart", "dmz-nic-tune.service"},
		// R-APPLY-60
		"apply shaping":            {paths.ShapingScript, "reapply"},
		"restart kea":              {"systemctl", "restart", "kea-dhcp4.service"},
		"restart dmz-dnsnames":     {"systemctl", "restart", "dmz-dnsnames.service"},
		"restart knot-resolver":    {"systemctl", "restart", "knot-resolver.service"},
		"restart keepalived":       {"systemctl", "restart", "keepalived.service"},
		"restart dmz-ha-guard":     {"systemctl", "restart", "dmz-ha-guard.service"},
		"restart conntrackd":       {"systemctl", "restart", "conntrackd.service"},
		"restart journald@dmz-dns": {"systemctl", "restart", "systemd-journald@dmz-dns.service"},
		"restart chrony":           {"systemctl", "restart", "chronyd.service"}, // R-TIME-14
	}
	if name == "reload apparmor" { // R-SEC-50: the profiles whose local file dmzd writes, before the daemons they confine restart
		if r := e.sh(ctx, apparmorReload); !r.OK() {
			return fail("handler %q failed: %s", name, strings.TrimSpace(r.Stderr+r.Stdout))
		}
		return nil
	}
	// R-FW-49: a proxy that does not start is said, never an apply's failure: the firewall, DHCP and DNS come after it, and AL-SVC-1 keeps naming it
	if name == "reload publish" || name == "restart publish" {
		script := "systemctl is-active --quiet dmz-publish.service && systemctl reload dmz-publish.service || systemctl restart dmz-publish.service"
		if name == "restart publish" { // systemd refuses to open a socket unit again while its service runs
			script = "systemd-sysusers /etc/sysusers.d/dmz-publish.conf; systemctl stop dmz-publish.service; systemctl restart dmz-publish.socket && systemctl start dmz-publish.service"
		}
		if r := e.sh(ctx, script); !r.OK() {
			e.say("warning: dmz-publish.service did not start (published names are not served; the rest is applied): %s; see journalctl -u dmz-publish.service", strings.TrimSpace(r.Stderr+r.Stdout))
		}
		return nil
	}
	// R-LOG-16: shipping only adds. A Vector that does not start is said, never an apply's failure: the firewall is applied and the logs stay on the box
	if name == "restart vector" {
		if r := e.run(ctx, "systemctl", "restart", "vector.service"); !r.OK() {
			e.say("warning: vector.service did not start (logs are not shipped; the box is applied): %s; see journalctl -u vector.service", strings.TrimSpace(r.Stderr+r.Stdout))
		}
		return nil
	}
	if argv, ok := simple[name]; ok {
		argv = e.familyUnits(argv) // R-APPLY-3: the family's names of the units (Debian: kea-dhcp4-server.service, chrony.service)
		if r := e.run(ctx, argv...); !r.OK() {
			return fail("handler %q failed: %s: %s", name, strings.Join(argv, " "), strings.TrimSpace(r.Stderr+r.Stdout))
		}
		if name == "reload nftables" {
			e.reinsertProvision(ctx)
			e.healNat(ctx)
		}
		if name == "reload networkd" {
			e.flushReleased(ctx)
		}
		return nil
	}
	switch name {
	case "set hostname": // R-CFG-64: systemd-hostnamed sets the static and the kernel's name; the daemon cannot (ProtectHostname)
		b, err := e.FS.ReadFile("/etc/hostname")
		if errors.Is(err, fs.ErrNotExist) || (err == nil && strings.TrimSpace(string(b)) == "") { // a rollback to a box that had none: the name stays
			e.say("set hostname: no /etc/hostname, the running name is left as it is")
			return nil
		}
		if err != nil {
			return fail("handler %q failed: %v", name, err)
		}
		if r := e.run(ctx, "hostnamectl", "set-hostname", strings.TrimSpace(string(b))); !r.OK() {
			return fail("handler %q failed: hostnamectl set-hostname: %s", name, strings.TrimSpace(r.Stderr+r.Stdout))
		}
	case "update ddns":
		e.updateDDNS(ctx)
	// R-DNS-18: the dnsdist handler, with the diagnostics on failure
	case "restart dnsdist":
		if r := e.run(ctx, "systemctl", "restart", "dnsdist.service"); !r.OK() {
			e.diagnose(ctx)
			return fail("handler %q failed: systemctl restart dnsdist.service: %s", name, strings.TrimSpace(r.Stderr))
		}
	case "reload bird":
		// BIRD's main configuration is the operator's (R-RTG-1): dmzd installs the files it includes, and a first apply on a node whose BIRD has no main config yet must not fail
		// because BIRD cannot start (rig run 469, phase H on a node where nothing had written /etc/bird.conf).
		if r := e.run(ctx, "systemctl", "is-active", "--quiet", "bird.service"); !r.OK() {
			if main := e.family().BirdMainFile(); func() bool { _, err := e.FS.Stat(main); return err != nil }() {
				e.say("bird: no main configuration (%s) yet, so BIRD is neither started nor reloaded: copy /etc/bird/dmz-example.conf to %s (it includes the dmzd files) and start bird.service", main, main)
				return nil
			}
		}
		// R-BGP-6: reload-or-restart starts a stopped BIRD
		if r := e.run(ctx, "systemctl", "reload-or-restart", "bird.service"); !r.OK() {
			return fail("handler %q failed: systemctl reload-or-restart bird.service: %s", name, strings.TrimSpace(r.Stderr+r.Stdout))
		}
	case "reload dnsdist":
		// R-APPLY-30: no restart fallback
		if r := e.run(ctx, "systemctl", "is-active", "--quiet", "dnsdist.service"); !r.OK() {
			e.say("reloaded: not running, it reads the data when it starts")
			return nil
		}
		r := e.run(ctx, "dnsdist", "-C", "/etc/dmz/dns-client.lua", "-c", "-e", "dmzReload()")
		if !strings.Contains(r.Stdout, "reloaded") {
			return fail("handler %q failed: %s", name, strings.TrimSpace(r.Stdout+r.Stderr))
		}
	case "reload keepalived":
		if r := e.sh(ctx, "systemctl is-active --quiet keepalived.service && systemctl reload keepalived.service || systemctl restart keepalived.service"); !r.OK() {
			return fail("handler %q failed: %s", name, strings.TrimSpace(r.Stderr))
		}
	case "reload dmz-dnsnames": // SIGHUP: the daemon re-reads leased.json
		e.sh(ctx, "systemctl is-active --quiet dmz-dnsnames.service && systemctl reload dmz-dnsnames.service || true")
	case "reload dmz-ha-guard":
		e.sh(ctx, "systemctl is-active --quiet dmz-ha-guard.service && systemctl reload dmz-ha-guard.service || true")
	case "restart dhcpcd-wan": // R-SW-46, Q-HA-35: the pinned DHCP servers changed; only the node that holds the shared WAN runs dhcpcd
		w := e.sharedWanName()
		if w == "" {
			return nil
		}
		if !e.holdsSharedWan() {
			e.say("dhcpcd-wan: this node does not hold the shared WAN: its dhcpcd reads the new pinned servers at its next pivot")
			return nil
		}
		e.say("dhcpcd-wan: this node holds the shared WAN: dhcpcd restarts with the new pinned servers (wan.dhcp_servers); the WAN is interrupted until the lease is confirmed")
		e.run(ctx, e.family().Sbin("dhcpcd"), "-f", paths.DhcpcdConf, "-x", w) // stop without a release, as a standby pivot does; nothing to stop is fine
		if r := e.run(ctx, e.family().Sbin("dhcpcd"), "-f", paths.DhcpcdConf, "-b", w); !r.OK() {
			return fail("handler %q failed: dhcpcd -b %s: %s", name, w, strings.TrimSpace(r.Stderr+r.Stdout))
		}
	case "reload vpn namespaces":
		for _, ns := range e.vpnPend {
			if r := e.run(ctx, "systemctl", "reload-or-restart", "dmz-vpn@"+ns+".service"); !r.OK() {
				return fail("handler %q failed: dmz-vpn@%s.service: %s", name, ns, strings.TrimSpace(r.Stderr))
			}
		}
	case "restart strongswan": // R-IPSEC-5: charon's own settings (strongswan.d) changed; a stopped charon is not started here (the service step does)
		if r := e.run(ctx, "systemctl", "try-restart", "strongswan.service"); !r.OK() {
			return fail("handler %q failed: systemctl try-restart strongswan.service: %s", name, strings.TrimSpace(r.Stderr+r.Stdout))
		}
	case "reload swanctl": // R-IPSEC-5, R-IPSEC-6: after the namespaces (the XFRM interfaces exist), charon loads connections and secrets; a charon that is not running reads them when it starts
		if r := e.run(ctx, "systemctl", "is-active", "--quiet", "strongswan.service"); !r.OK() {
			e.say("swanctl: strongswan is not running here, it loads the configuration when it starts")
			return nil
		}
		if r := e.run(ctx, "swanctl", "--load-all", "--noprompt"); !r.OK() {
			return fail("handler %q failed: swanctl --load-all: %s", name, strings.TrimSpace(r.Stderr+r.Stdout))
		}
	default:
		return fail("unknown handler %q", name)
	}
	return nil
}

// healNat is R-NAT-9 after a ruleset load: the conntrack entries that leave the WAN with a LAN source and no NAT are deleted, so a flow that began while
// the old ruleset (or none) did not translate it is translated from its next packet. Best effort: it never fails the apply; it prints a line only when it
// found something (the heal logs it under dmz-nat too).
func (e *Engine) healNat(ctx context.Context) {
	s := e.in.Extras.NatHeal
	if s.Wan == "" {
		return
	}
	run := func(ctx context.Context, argv ...string) (string, error) {
		r := e.run(ctx, argv...)
		if r.Err != nil {
			return r.Stdout, r.Err
		}
		if r.Code != 0 {
			return r.Stdout, fmt.Errorf("%s: exit status %d: %s", argv[0], r.Code, strings.TrimSpace(r.Stderr))
		}
		return r.Stdout, nil
	}
	if r, err := natleak.Heal(ctx, run, s, "ruleset load"); err == nil && len(r.Found) > 0 {
		e.say("%s", r.Summary())
	}
}

// ProvisionState is the state file of provisioning mode (R-CLI-73); while it exists, the webbs opening is a runtime rule the ruleset reload removes.
const ProvisionState = "/var/lib/dmz/provision.json"

// reinsertProvision is R-WEB-65: after the ruleset is reloaded, the runtime opening of provisioning mode is put back, so the browser that drives this
// apply keeps its page and can confirm it. Best effort: a failure is one line and never fails the apply.
func (e *Engine) reinsertProvision(ctx context.Context) {
	if _, err := e.FS.Stat(ProvisionState); err != nil {
		return
	}
	if r := e.run(ctx, "dmzctl", "provision", "reinsert"); !r.OK() {
		e.say("provisioning: the webbs firewall opening could not be put back (dmzctl provision reinsert): " + strings.TrimSpace(r.Stderr+r.Stdout))
	}
}

// holdsSharedWan reports whether this node holds the shared WAN now: the pivot creates the shared WAN device on the active node and deletes it on the standby
// (R-SW-6), so the device's existence is the role that matters to dhcpcd (R-SW-46).
func (e *Engine) holdsSharedWan() bool {
	w := e.sharedWanName()
	if w == "" {
		return false
	}
	_, err := e.FS.Stat("/sys/class/net/" + w)
	return err == nil
}

// sharedWanName is the shared WAN device: the input's, else the one dhcpcd-wan.conf allows. A rollback runs the restored files' handlers with no
// input, and must still restart dhcpcd with the list it puts back.
func (e *Engine) sharedWanName() string {
	if e.in.Extras.SharedWan != "" {
		return e.in.Extras.SharedWan
	}
	b, err := e.FS.ReadFile(paths.DhcpcdConf)
	if err != nil {
		return ""
	}
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.Fields(l); len(f) == 2 && f[0] == "allowinterfaces" {
			return f[1]
		}
	}
	return ""
}

// updateDDNS is the `update ddns` handler (R-APPLY-29 row 19, R-DNS-30, Q-DNS-13): the ddns names changed, so the update runs now rather than at the next
// timer tick, and each name's result is printed. It never fails the apply: the network change is done, and a name that keeps failing raises AL-DDNS-1.
func (e *Engine) updateDDNS(ctx context.Context) {
	start := time.Now().Truncate(time.Second)
	r := e.run(ctx, "systemctl", "start", "dmz-ddns-update.service")
	b, _ := e.FS.ReadFile(ddns.StateFile)
	lines := ddns.Since(ddns.ParseState(b), start)
	for _, l := range lines {
		e.say("ddns: %s", l)
	}
	switch {
	case !r.OK():
		e.say("ddns: the update did not succeed (dmzctl ddns status; the timer tries again every 5 minutes, and AL-DDNS-1 is raised if a name keeps failing)")
	case len(lines) == 0:
		e.say("ddns: no name sent (each is unchanged, or this node is not the HA master; dmzctl ddns status)")
	}
}

// familyUnits maps the unit names in a command to the family's (R-APPLY-3).
func (e *Engine) familyUnits(argv []string) []string {
	f := e.family()
	if len(f.Units) == 0 {
		return argv
	}
	out := make([]string, len(argv))
	for i, a := range argv {
		out[i] = f.Unit(a)
	}
	return out
}
