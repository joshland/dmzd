// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// rootNeeds is what every runnable dmzctl command needs of its user (R-CLI-89), as each declares it in its cli.Spec. A command added to the
// tree, or one whose declaration changes, fails TestRootRule_RCLI89_EveryCommandDeclares until it is listed here: the list is the review.
//
//   - RootYes: changes the system or reads root-only state (the daemon's socket, nft, conntrack, the journals, /etc/dmz/wg, Kea's socket);
//     stops at once without root.
//   - RootConfig: reads only gateway.yml or the file it is given; stops only when that file cannot be read.
//   - RootPartial: status alone (Q-CLI-19 open point 11): it shows what it can and says that the view is partial.
//   - RootNone: help, completion, the login message, the commands a non-root login runs (host probe for the probe login, installer shell
//     and dialog for the installer account), files the user names (secret generate and set, migrate opnsense), and the remote-only stubs
//     (config, plan, rollback), which say that they need --host.
//
// Two decide from their arguments (RootFn, TestRootRule_RCLI89_ArgumentsWaive): setup needs nothing with --output, --dry-run, --validate or
// --help after `--`; migrate opnsense needs root only with --import-secrets.
var rootNeeds = map[string]cli.RootNeed{
	"validate":                cli.RootConfig,
	"fmt":                     cli.RootConfig,
	"edit node":               cli.RootYes,
	"ports":                   cli.RootConfig,
	"apply":                   cli.RootYes,
	"setup":                   cli.RootYes,
	"status":                  cli.RootPartial,
	"status lldp":             cli.RootNone, // R-LINK-15: networkctl lldp, read only
	"status uplinks":          cli.RootYes,  // R-MWAN-8: GET /v1/uplinks on the root-only socket
	"monitor":                 cli.RootYes,
	"monitor status":          cli.RootYes,
	"monitor on":              cli.RootYes,
	"monitor off":             cli.RootYes,
	"conn list":               cli.RootYes,
	"conn top":                cli.RootYes,
	"conn watch":              cli.RootYes,
	"conn stats":              cli.RootYes,
	"conn kill":               cli.RootYes,
	"conn drops":              cli.RootYes,
	"conn nat-heal":           cli.RootYes, // R-NAT-9: conntrack -L and -D
	"dns reload":              cli.RootYes,
	"dns leases":              cli.RootYes,
	"dns status":              cli.RootYes,
	"dns reconcile":           cli.RootYes,
	"dns override list":       cli.RootConfig,
	"dns override host add":   cli.RootYes,
	"dns override host rm":    cli.RootYes,
	"dns override zone add":   cli.RootYes,
	"dns override zone rm":    cli.RootYes,
	"dns history":             cli.RootYes,
	"dns top":                 cli.RootYes,
	"dns stats":               cli.RootYes,
	"dns flush":               cli.RootYes,
	"dhcp status":             cli.RootYes,
	"dhcp leases":             cli.RootYes,
	"dhcp history":            cli.RootYes,
	"dhcp release":            cli.RootYes,
	"dhcp reserve":            cli.RootYes,
	"addr list":               cli.RootConfig,
	"addr add":                cli.RootYes,
	"addr rm":                 cli.RootYes,
	"route list":              cli.RootConfig, // R-CLI-119
	"route add":               cli.RootYes,
	"route rm":                cli.RootYes,
	"fw show":                 cli.RootYes,
	"fw counters":             cli.RootYes,
	"fw rules":                cli.RootConfig,
	"fw preset expand":        cli.RootYes,
	"fw snat list":            cli.RootConfig,
	"fw snat add":             cli.RootYes,
	"fw snat rm":              cli.RootYes,
	"fw forward list":         cli.RootConfig,
	"fw forward add":          cli.RootYes,
	"fw forward rm":           cli.RootYes,
	"ha status":               cli.RootYes,
	"ha history":              cli.RootYes,
	"ha failover":             cli.RootYes,
	"ha takeback":             cli.RootYes,
	"ha takeover":             cli.RootYes,
	"ha resync":               cli.RootYes,
	"ha rate-reset":           cli.RootYes,
	"ha maintenance":          cli.RootYes,
	"ha pair":                 cli.RootYes,
	"ha seal":                 cli.RootYes, // R-HA-52: writes /var/lib/dmz/ha
	"ha hold":                 cli.RootYes, // R-HA-59: writes /var/lib/dmz/ha/hold
	"ha ca show":              cli.RootYes, // the HA key directory is 0750 (R-API-22)
	"ha ca status":            cli.RootYes,
	"ha convert":              cli.RootConfig,
	"iface list":              cli.RootConfig,
	"links":                   cli.RootConfig, // Q-CLI-28: the bare command lists
	"links list":              cli.RootConfig,
	"links add vlan":          cli.RootYes,
	"links add bond":          cli.RootYes,
	"links add bridge":        cli.RootYes,
	"links rm":                cli.RootYes,
	"links apply":             cli.RootYes,
	"links legacy":            cli.RootYes,
	"links role":              cli.RootYes,
	"iface rename":            cli.RootYes,
	"iface assign":            cli.RootYes,
	"iface add":               cli.RootYes,
	"iface rm":                cli.RootYes,
	"ifconfig":                cli.RootConfig,
	"ifconfig show":           cli.RootConfig,
	"ifconfig adopt":          cli.RootYes,
	"ifconfig rename":         cli.RootYes,
	"ifconfig takeover":       cli.RootYes,
	"ifconfig set":            cli.RootYes,
	"ifconfig unset":          cli.RootYes,
	"ifconfig tune":           cli.RootYes,
	"ifconfig features":       cli.RootNone,
	"ha sync status":          cli.RootYes,
	"ha sync off":             cli.RootYes,
	"ha sync on":              cli.RootYes,
	"ha sync push":            cli.RootYes,
	"ha peer recover":         cli.RootYes, // hashes the secret files (R-HA-54)
	"ha peer setup":           cli.RootYes,
	"ha peer status":          cli.RootYes,
	"ha add":                  cli.RootYes,
	"ha plan":                 cli.RootConfig,
	"ipv6 tunnel status":      cli.RootYes,
	"ipv6 tunnel update":      cli.RootYes,
	"shaping status":          cli.RootYes,
	"shaping sample":          cli.RootYes,
	"vpn status":              cli.RootYes,
	"vpn init":                cli.RootYes,
	"vpn ns list":             cli.RootYes,
	"vpn ns shell":            cli.RootYes,
	"vpn ns exec":             cli.RootYes,
	"vpn ping":                cli.RootYes,
	"vpn trace":               cli.RootYes,
	"vpn request import":      cli.RootYes,
	"vpn request add":         cli.RootYes,
	"vpn request list":        cli.RootYes,
	"vpn request show":        cli.RootYes,
	"vpn request approve":     cli.RootYes,
	"vpn request deny":        cli.RootYes,
	"vpn client list":         cli.RootYes,
	"vpn client show":         cli.RootYes,
	"vpn client rm":           cli.RootYes,
	"vpn client rotate":       cli.RootYes,
	"vpn site add":            cli.RootYes,
	"vpn site list":           cli.RootYes,
	"vpn site show":           cli.RootYes,
	"vpn site rm":             cli.RootYes,
	"vpn policy show":         cli.RootYes,
	"vpn policy set":          cli.RootYes,
	"vpn key show-public":     cli.RootYes,
	"vpn key rotate":          cli.RootYes,
	"vpn access":              cli.RootYes,
	"vpn explain":             cli.RootYes,
	"vpn map":                 cli.RootYes,
	"confirm":                 cli.RootYes,
	"change":                  cli.RootYes,
	"change keep":             cli.RootYes,
	"change address add":      cli.RootYes,
	"change address rm":       cli.RootYes,
	"change dns host add":     cli.RootYes,
	"change dns host rm":      cli.RootYes,
	"change dns zone add":     cli.RootYes,
	"change dns zone rm":      cli.RootYes,
	"change forward add":      cli.RootYes,
	"change forward rm":       cli.RootYes,
	"change reserve add":      cli.RootYes,
	"change snat add":         cli.RootYes,
	"change snat rm":          cli.RootYes,
	"change zone add":         cli.RootYes,
	"undo":                    cli.RootYes,
	"undo list":               cli.RootYes,
	"undo to":                 cli.RootYes,
	"converged":               cli.RootYes,
	"backup create":           cli.RootYes,
	"backup list":             cli.RootYes,
	"backup show":             cli.RootYes,
	"backup prune":            cli.RootYes,
	"restore":                 cli.RootYes,
	"ddns status":             cli.RootYes,
	"ddns add":                cli.RootYes,
	"ddns remove":             cli.RootYes,
	"ddns enable":             cli.RootYes,
	"ddns disable":            cli.RootYes,
	"ddns update":             cli.RootYes,
	"diagram":                 cli.RootConfig,
	"emergency listen-on":     cli.RootYes,
	"emergency off":           cli.RootYes,
	"emergency status":        cli.RootYes,
	"features":                cli.RootConfig,
	"help":                    cli.RootNone,
	"motd":                    cli.RootNone,
	"installer enable":        cli.RootYes,
	"installer disable":       cli.RootYes,
	"installer status":        cli.RootYes,
	"installer shell":         cli.RootNone,
	"installer dialog":        cli.RootNone,
	"probe enable":            cli.RootYes,
	"probe disable":           cli.RootYes,
	"probe status":            cli.RootYes,
	"host check":              cli.RootYes,
	"host adopt":              cli.RootYes,
	"host takeover":           cli.RootYes,
	"host status":             cli.RootYes,
	"host confirm":            cli.RootYes,
	"host rollback":           cli.RootYes,
	"host probe":              cli.RootNone,
	"takeover":                cli.RootYes,
	"journal":                 cli.RootYes,
	"journal on":              cli.RootYes,
	"journal off":             cli.RootYes,
	"journal status":          cli.RootYes,
	"journal show":            cli.RootYes,
	"migrate opnsense":        cli.RootYes,
	"migrate check":           cli.RootConfig,
	"migrate upgrade":         cli.RootConfig,
	"migrate scrub":           cli.RootNone,
	"migrate split":           cli.RootConfig,
	"routing status":          cli.RootYes,
	"secret generate":         cli.RootNone,
	"secret set":              cli.RootNone,
	"secret check":            cli.RootConfig,
	"web user add":            cli.RootYes, // R-SEC-52: root's 0600 web users file
	"web user passwd":         cli.RootYes,
	"web user remove":         cli.RootYes,
	"web user list":           cli.RootYes,
	"secret migrate":          cli.RootYes,
	"secrets migrate":         cli.RootYes,
	"expire":                  cli.RootYes,
	"expire list":             cli.RootYes,
	"expire run":              cli.RootYes,
	"unmanage":                cli.RootYes,
	"config":                  cli.RootConfig,
	"config backup create":    cli.RootYes,
	"config backup list":      cli.RootYes,
	"config backup show":      cli.RootYes,
	"config backup prune":     cli.RootYes,
	"config restore":          cli.RootYes,
	"config export":           cli.RootConfig,
	"config import":           cli.RootYes,
	"config migrate opnsense": cli.RootYes,
	"config migrate check":    cli.RootConfig,
	"config migrate upgrade":  cli.RootConfig,
	"config migrate scrub":    cli.RootNone,
	"config migrate split":    cli.RootConfig,
	"plan":                    cli.RootNone,
	"rollback":                cli.RootNone,
	"diag":                    cli.RootYes,
	"diag start":              cli.RootYes,
	"diag stop":               cli.RootYes,
	"diag status":             cli.RootYes,
	"bootstrap":               cli.RootYes,
	"bootstrap rollback":      cli.RootYes,
	"webbs on":                cli.RootYes,
	"webbs off":               cli.RootYes,
	"webbs status":            cli.RootYes,
	"provision start":         cli.RootYes,
	"provision off":           cli.RootYes,
	"provision reinsert":      cli.RootYes,
	"provision status":        cli.RootYes,
	"provision terraform":     cli.RootYes,
	"doctor":                  cli.RootYes,
	"test":                    cli.RootYes,
	"completion":              cli.RootNone,
}

// runnable lists the paths of every command of the tree that runs (has a Run).
func runnable(s *cli.Spec, prefix []string, out *[]string) {
	for _, c := range s.Subs {
		p := append(append([]string(nil), prefix...), c.Name)
		if c.Run != nil {
			*out = append(*out, strings.Join(p, " "))
		}
		runnable(c, p, out)
	}
}

// R-CLI-89: every top-level command declares what it needs (no RootInherit at the top), and every runnable command's need is the one listed.
func TestRootRule_RCLI89_EveryCommandDeclares(t *testing.T) {
	root := cli.Root("dmzctl")
	for _, s := range root.Subs {
		if s.Root == cli.RootInherit && s.RootFn == nil {
			t.Errorf("dmzctl %s declares no Root in its cli.Spec (R-CLI-89)", s.Name)
		}
	}
	var paths []string
	runnable(root, nil, &paths)
	seen := map[string]bool{}
	for _, p := range paths {
		seen[p] = true
		want, ok := rootNeeds[p]
		if !ok {
			t.Errorf("dmzctl %s is not in rootNeeds: add it with what it needs (R-CLI-89)", p)
			continue
		}
		if got := cli.EffectiveRoot(root, strings.Fields(p), nil); got != want {
			t.Errorf("dmzctl %s needs %v, rootNeeds says %v", p, got, want)
		}
	}
	for p := range rootNeeds {
		if !seen[p] {
			t.Errorf("rootNeeds lists %q, which is not a runnable dmzctl command", p)
		}
	}
}

func runAs(t *testing.T, euid int, argv ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr, c.Stdin = &out, &errb, strings.NewReader("")
	c.Env = func(string) string { return "" }
	c.Socket = ""
	c.Euid = func() int { return euid }
	code := cli.Execute(c, cli.Root("dmzctl"), argv)
	return code, out.String(), errb.String()
}

// R-CLI-89: the field's cases. Without root, a command that needs it stops before doing anything with one line that names the sudo command;
// setup and migrate opnsense decide from their arguments.
func TestRootRule_RCLI89_ArgumentsWaive(t *testing.T) {
	tests := []struct {
		argv    []string
		refused string // the exact stderr of a refusal; "" means not refused by the rule
	}{
		{[]string{"journal", "on"}, "dmzctl journal on needs root: run sudo dmzctl journal on\n"},
		{[]string{"setup"}, "dmzctl setup needs root: run sudo dmzctl setup\n"},
		{[]string{"setup", "--", "--help"}, ""},
		{[]string{"setup", "--", "--output", "/nonexistent/x.yml", "--validate", "/nonexistent/y.yml"}, ""},
		{[]string{"migrate", "opnsense", "--in", "/nonexistent/config.xml"}, ""},
		{[]string{"migrate", "opnsense", "--in", "/nonexistent/config.xml", "--import-secrets"}, "dmzctl migrate opnsense needs root: run sudo dmzctl migrate opnsense --in /nonexistent/config.xml --import-secrets\n"},
		{[]string{"help"}, ""},
	}
	for _, tc := range tests {
		code, _, errb := runAs(t, 1000, tc.argv...)
		refused := strings.Contains(errb, " needs root")
		switch {
		case tc.refused != "" && (errb != tc.refused || code != 1):
			t.Errorf("%v: exit %d, stderr %q, want %q", tc.argv, code, errb, tc.refused)
		case tc.refused == "" && refused:
			t.Errorf("%v: refused by the root rule: %q", tc.argv, errb)
		}
	}
}

// R-CLI-90: bare dmzctl, dmzctl -h and dmzctl help print the short help: one screen (at most 25 lines, 80 columns), the commands by task, the
// root hint and where the rest is. Every command it names is a real top-level command. help advanced lists the others, help --all everything.
func TestShortHelp_RCLI90(t *testing.T) {
	root := cli.Root("dmzctl")
	top := map[string]*cli.Spec{}
	for _, s := range root.Subs {
		top[s.Name] = s
	}
	for _, n := range cli.ShortHelpNames() {
		if top[n] == nil {
			t.Errorf("the short help names %q, which is not a dmzctl command", n)
		}
	}
	short := cli.ShortHelp("dmzctl")
	lines := strings.Split(strings.TrimSuffix(short, "\n"), "\n")
	if len(lines) > 25 {
		t.Errorf("the short help has %d lines, more than 25", len(lines))
	}
	for _, l := range lines {
		if len(l) > 80 {
			t.Errorf("line wider than 80 columns: %q", l)
		}
	}
	for _, want := range []string{"Bring up", "Look", "Change", "Undo", "need root", "help advanced", "help --all", "help TOPIC"} {
		if !strings.Contains(short, want) {
			t.Errorf("the short help lacks %q", want)
		}
	}
	for _, tc := range []struct {
		argv []string
		code int
	}{{nil, 2}, {[]string{"-h"}, 0}, {[]string{"--help"}, 0}, {[]string{"help"}, 0}} {
		code, out, _ := runAs(t, 1000, tc.argv...)
		if code != tc.code || out != short {
			t.Errorf("dmzctl %v: exit %d (want %d), output %q", tc.argv, code, tc.code, out)
		}
	}
	// help advanced: every top-level command the short help leaves out, and none it names
	code, adv, _ := runAs(t, 1000, "help", "advanced")
	if code != 0 {
		t.Errorf("help advanced: exit %d", code)
	}
	inShort := map[string]bool{}
	for _, n := range cli.ShortHelpNames() {
		inShort[n] = true
	}
	for _, s := range root.Subs {
		listed := strings.Contains(adv, "\n  "+s.Name+" ")
		if listed == inShort[s.Name] {
			t.Errorf("help advanced: %q listed=%v, in the short help=%v", s.Name, listed, inShort[s.Name])
		}
	}
	// help --all: the whole generated list with the global options
	code, all, _ := runAs(t, 1000, "help", "--all")
	if code != 0 || !strings.Contains(all, "--identity") {
		t.Errorf("help --all: exit %d, %q", code, all)
	}
	for _, s := range root.Subs {
		if !strings.Contains(all, "\n  "+s.Name+" ") {
			t.Errorf("help --all lacks %q", s.Name)
		}
	}
	// a group's own -h is the generated help, unchanged
	if code, out, _ := runAs(t, 1000, "ha", "-h"); code != 0 || !strings.HasPrefix(out, "usage: dmzctl ha") {
		t.Errorf("ha -h: exit %d, %q", code, out)
	}
}
