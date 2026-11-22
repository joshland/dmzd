// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// handlerOrder is the table of R-APPLY-29: a flush runs each notified handler once, in this order, not in notification order.
var handlerOrder = []string{
	"daemon-reload", "reload sysctl", "reload networkd", "reload nftables", "restart dmz-nic-tune", "apply shaping", "restart kea", "restart knot-resolver",
	"restart dnsdist", "reload dnsdist", "restart dmz-dnsnames", "reload dmz-dnsnames", "restart keepalived", "reload keepalived", "reload dmz-ha-guard", "restart dmz-ha-guard",
	"restart conntrackd", "restart journald@dmz-dns", "reload bird", "reload vpn namespaces", "restart chrony",
}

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

func (e *Engine) handler(ctx context.Context, name string) error {
	simple := map[string][]string{
		"daemon-reload": {"systemctl", "daemon-reload"},
		// report-48: only dmzd's own file. `sysctl --system` re-applies every file, and from dmzd.service's private mount namespace the kernel refuses
		// Arch's own coredump pipe (kernel.core_pattern, 50-coredump.conf: Invalid argument), which failed every daemon apply that touched sysctl
		"reload sysctl":            {"sysctl", "-e", "-p", "/etc/sysctl.d/90-dmz.conf"},
		"reload networkd":          {"networkctl", "reload"},
		"reload nftables":          {"nft", "-f", "/etc/nftables.conf"},
		"restart dmz-nic-tune":     {"systemctl", "restart", "dmz-nic-tune.service"},
		"apply shaping":            {paths.ShapingScript, "reapply"},
		"restart kea":              {"systemctl", "restart", "kea-dhcp4.service"},
		"restart dmz-dnsnames":     {"systemctl", "restart", "dmz-dnsnames.service"},
		"restart knot-resolver":    {"systemctl", "restart", "knot-resolver.service"},
		"restart keepalived":       {"systemctl", "restart", "keepalived.service"},
		"restart dmz-ha-guard":     {"systemctl", "restart", "dmz-ha-guard.service"},
		"restart conntrackd":       {"systemctl", "restart", "conntrackd.service"},
		"restart journald@dmz-dns": {"systemctl", "restart", "systemd-journald@dmz-dns.service"},
		"restart chrony":           {"systemctl", "restart", "chronyd.service"},
	}
	if argv, ok := simple[name]; ok {
		if r := e.run(ctx, argv...); !r.OK() {
			return fail("handler %q failed: %s: %s", name, strings.Join(argv, " "), strings.TrimSpace(r.Stderr+r.Stdout))
		}
		if name == "reload nftables" {
			e.reinsertProvision(ctx)
		}
		return nil
	}
	switch name {
	case "restart dnsdist":
		if r := e.run(ctx, "systemctl", "restart", "dnsdist.service"); !r.OK() {
			e.diagnose(ctx)
			return fail("handler %q failed: systemctl restart dnsdist.service: %s", name, strings.TrimSpace(r.Stderr))
		}
	case "reload bird":
		// BIRD's main configuration is the operator's (R-RTG-1): dmzd installs the files it includes, and a first apply on a node whose BIRD has no main config yet must not fail
		// because BIRD cannot start (rig run 469, phase H on a node where nothing had written /etc/bird.conf).
		if r := e.run(ctx, "systemctl", "is-active", "--quiet", "bird.service"); !r.OK() {
			if _, err := e.FS.Stat("/etc/bird.conf"); err != nil {
				e.say("bird: no main configuration (/etc/bird.conf) yet, so BIRD is neither started nor reloaded: copy /etc/bird/dmz-example.conf to /etc/bird/bird.conf (it includes the dmzd files), put it at /etc/bird.conf and start bird.service")
				return nil
			}
		}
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
	case "reload vpn namespaces":
		for _, ns := range e.vpnPend {
			if r := e.run(ctx, "systemctl", "reload-or-restart", "dmz-vpn@"+ns+".service"); !r.OK() {
				return fail("handler %q failed: dmz-vpn@%s.service: %s", name, ns, strings.TrimSpace(r.Stderr))
			}
		}
	default:
		return fail("unknown handler %q", name)
	}
	return nil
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
