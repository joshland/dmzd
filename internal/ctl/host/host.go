// SPDX-License-Identifier: GPL-2.0-only

// Package host is `dmzctl host`: getting a base-installed Arch box from NetworkManager (or netctl) to dmzd's management of its interfaces.
//
//	dmzctl host check              what stands in the way (read-only)
//	dmzctl host adopt [--write]    a draft gateway.yml from the network the box has now
//	dmzctl host takeover           stop NetworkManager, hand the interfaces to systemd-networkd and apply the config, under a dead-man timer
//	dmzctl host confirm            keep it: cancel the timer and mask NetworkManager
package host

import (
	"bytes"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

func init() { cli.Register(Spec()) }

// Timer is the transient unit of the dead-man timer; RollbackScript is what it runs.
const (
	Timer          = "dmz-takeover-rollback"
	RollbackScript = "/usr/lib/dmz/takeover-rollback.sh"
)

// Spec is the `host` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "host", Root: cli.RootYes, Help: "prepare this Arch box for dmzd: check, draft a config, take over the interfaces",
		Desc: "dmzctl host: from a base-installed Arch box to dmzd managing its interfaces.\n\n" +
			"  dmzctl host check               what stands in the way\n" +
			"  dmzctl host adopt --write       a draft /etc/dmz/gateway.yml from the current network\n" +
			"  dmzctl host takeover            stop NetworkManager and everything that competes (DNS, DHCP, NTP, firewall, routing daemons), start systemd-networkd, apply the config (rolls back by itself)\n" +
			"  dmzctl host confirm             keep the result\n" +
			"  dmzctl host rollback            undo a takeover that waits for its confirm, now\n",
		Subs: []*cli.Spec{
			{Name: "check", Help: "what stands in the way of dmzd (read-only); --tf-ready: is the box ready for Terraform",
				Flags: []*cli.Flag{
					{Names: []string{"--tf-ready"}, Dest: "tf-ready", Kind: cli.Bool, Help: "the Terraform-ready list (R-CLI-62)"},
					{Names: []string{"--from"}, Dest: "from", Kind: cli.String, Metavar: "CIDR|ADDR", Help: "with --tf-ready: the workstation's address or network"}}, Run: runCheck},
			{Name: "adopt", Help: "a draft gateway.yml from the running network",
				Flags: []*cli.Flag{
					{Names: []string{"--wan"}, Dest: "wan", Kind: cli.String, Metavar: "NIC", Help: "the WAN NIC (name or MAC); the default-route NIC is only the guess"},
					{Names: []string{"--lan"}, Dest: "lan", Kind: cli.String, Metavar: "NIC", Help: "the LAN NIC (name or MAC); the next ethernet NIC is only the guess"},
					{Names: []string{"--write"}, Dest: "write", Kind: cli.Bool, Help: "write it to the config path (refuses to replace a file)"},
					{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "with --write: replace an existing file"},
				}, Run: runAdopt},
			{Name: "takeover", Help: "hand the interfaces to dmzd under a dead-man timer",
				Flags: []*cli.Flag{{Names: []string{"--window"}, Dest: "window", Kind: cli.String, Default: "10", Metavar: "MIN", Help: "minutes to confirm before it rolls back (1 to 60)"},
					{Names: []string{"--rename-links"}, Dest: "rename", Kind: cli.Bool, Help: "rename the NICs to the names of the config now (each link drops briefly: use the console, not ssh over one of them)"},
					{Names: []string{"--keep"}, Dest: "keep", Kind: cli.Append, Metavar: "UNIT", Help: "do not stop this unit (repeatable); if it holds a port dmzd needs, the takeover refuses (R-CLI-68)"},
					{Names: []string{"--auto-confirm"}, Dest: "auto-confirm", Kind: cli.Bool, Hidden: true, Help: "verify the box and confirm by itself, roll back when a check fails (R-CLI-71; set by `dmzctl takeover`)"},
					{Names: []string{"--internal-run"}, Dest: "internal", Kind: cli.Bool, Hidden: true, Help: "run by the transient unit (R-CLI-54)"}},
				Run: runTakeover},
			{Name: "status", Help: "the state of the last takeover (R-CLI-54)", Run: runStatus},
			{Name: "confirm", Help: "keep the takeover: cancel the timer, mask NetworkManager", Run: runConfirm},
			{Name: "rollback", Help: "undo a waiting takeover now, without waiting for the timer", Run: runRollback},
			{Name: "probe", Root: cli.RootNone, Help: "print this box's hardware and NIC facts as one JSON object (read-only; the forced command of the probe login, R-WEB-58)", Run: runProbe},
		},
	}
}

func unit(c *cli.Ctx, verb, name string) string {
	return strings.TrimSpace(c.ExecRaw(10*time.Second, applyCmd("systemctl", verb, name)).Stdout)
}

// ------------------------------------------------------------------ check

// Rows runs the read-only checks of `dmzctl host check` against the config at path.
func Rows(c *cli.Ctx, path string) []Row {
	var rows []Row
	add := func(level, what, detail string) { rows = append(rows, Row{level, what, detail}) }

	fam := distro.FromRoot(c.RP) // R-APPLY-3: the distribution table
	if fam != nil {
		add("ok", "operating system", fam.Name)
	} else {
		add("FIX", "operating system", "dmzd supports Arch Linux, Fedora and Debian only")
	}
	nm, nmEn := unit(c, "is-active", "NetworkManager.service"), unit(c, "is-enabled", "NetworkManager.service")
	switch {
	case nm == "active":
		add("FIX", "NetworkManager", "active: it fights systemd-networkd over the same links (the apply refuses). dmzctl host takeover")
	case nmEn == "enabled":
		add("FIX", "NetworkManager", "enabled: it starts at the next boot. dmzctl host takeover, then confirm")
	default:
		add("ok", "NetworkManager", "not active, not enabled")
	}
	if out := strings.TrimSpace(c.ExecRaw(10*time.Second, applyCmd("systemctl", "list-units", "--state=active", "--no-legend", "--plain", "netctl@*.service", "netctl-auto@*.service")).Stdout); out != "" {
		add("FIX", "netctl", "a netctl profile is active; `netctl stop-all` and disable it")
	}
	switch {
	case unit(c, "is-active", "systemd-networkd.service") == "active":
		add("ok", "systemd-networkd", "active")
	case networkdMissing(c, fam):
		// Q-FED-4: Fedora ships systemd-networkd as a package of its own; the takeover installs it, so this is a FIX of `host check` only (like NetworkManager)
		add("FIX", "systemd-networkd", "not installed ("+fam.PM.Hint([]string{fam.Networkd})+"): dmzctl host takeover installs it")
	default:
		add("info", "systemd-networkd", "not active: the takeover starts it")
	}
	rows = append(rows, port53Row(c, path))  // R-CLI-67
	if f := foreignDmzFiles(c); len(f) > 0 { // report-86: the takeover's rollback deletes every *-dmz-* networkd file
		add("warn", "networkd files", "not written by dmzd but named *-dmz-*, so a rolled-back takeover deletes them: "+strings.Join(f, ", ")+". Rename them (e.g. 10-local-wan.network)")
	}
	if unit(c, "is-active", "docker.service") == "active" {
		add("warn", "docker", "active: it installs firewall rules of its own. On a firewall: systemctl mask --now docker.service docker.socket")
	}
	for _, t := range []string{"nft", "ip", "wg", "conntrack", "ethtool"} {
		if c.ExecRaw(5*time.Second, applyCmd("sh", "-c", "command -v "+t)).Err != nil {
			add("FIX", t, "not installed ("+installHint(fam, t)+")")
		}
	}
	// R-CLI-52 F6: the running kernel must have its modules (pacman -Syu replaces /lib/modules/<release> and the old kernel cannot load anything until
	// the reboot), and the modules dmzd needs must be loadable (builtin counts). A known failure of Arch boxes (owner, 2026-11-20).
	if rel := strings.TrimSpace(c.ExecRaw(5*time.Second, applyCmd("uname", "-r")).Stdout); rel != "" {
		if _, err := os.Stat(c.RP("/lib/modules/" + rel)); err != nil {
			add("FIX", "kernel modules", "the running kernel "+rel+" has no /lib/modules/"+rel+": the kernel was updated and the box not rebooted. Reboot (a takeover would fail at the first nft call)")
		} else if r := c.ExecRaw(10*time.Second, applyCmd("modprobe", "-n", "nf_tables", "nf_conntrack")); r.Err != nil {
			add("FIX", "kernel modules", "nf_tables or nf_conntrack cannot be loaded ("+firstLine(strings.TrimSpace(r.Stderr))+"): modprobe -n nf_tables nf_conntrack")
		} else {
			add("ok", "kernel modules", "kernel "+rel+": nf_tables and nf_conntrack load")
		}
	}
	// R-CLI-52 F6: the kernel's nftables interface must answer. A kernel updated without a reboot (its modules gone), or a userspace newer than the kernel,
	// shows up here as "cache initialization failed" and would otherwise fail the takeover at the first `nft -c` (report-36).
	if r := c.ExecRaw(10*time.Second, applyCmd("nft", "list", "tables")); r.Err != nil {
		msg := strings.TrimSpace(r.Stderr)
		if msg == "" {
			msg = r.Err.Error()
		}
		if strings.Contains(msg, "Operation not permitted") || strings.Contains(msg, "Permission denied") {
			add("info", "nftables kernel", "not checked: run with sudo")
		} else {
			add("FIX", "nftables kernel", "the kernel's nf_tables does not answer ("+firstLine(msg)+"): reboot if the kernel was updated (uname -r vs ls /lib/modules), else modprobe nf_tables")
		}
	}
	// Q-HA-9: the peer's hash arrives with the pairing token (bootstrap --join), so host check only reports whether this node has a usable machine-id.
	if b, err := os.ReadFile(c.RP("/etc/machine-id")); err != nil || strings.TrimSpace(string(b)) == "" {
		add("warn", "machine-id", "/etc/machine-id is empty or missing: run systemd-machine-id-setup (a pair needs two different ids, Q-HA-9)")
	}
	switch cfg, err := cli.LoadConfig(path); {
	case err != nil:
		add("info", "gateway.yml", path+" does not exist or cannot be read: "+unreadableHint(path))
	default:
		if _, merr := model.Resolve(cfg); merr != nil {
			add("FIX", "gateway.yml", path+" is invalid: dmzctl validate")
		} else {
			add("ok", "gateway.yml", path+" is valid")
		}
		if m, merr := model.Resolve(cfg); merr == nil {
			rows = append(rows, SysctlRows(m)...)
			rows = append(rows, SecretRows(c, m, cfg)...) // R-CLI-52 F1: a secret file the apply needs
			rows = append(rows, LockOutRows(c, m)...)     // R-CLI-52 F1: the admin's ssh session
		}
	}
	return rows
}

// Row is one line of `host check`: Level is ok, info, warn or FIX.
type Row struct{ Level, What, Detail string }

func runCheck(c *cli.Ctx, a *cli.Args) int {
	if a.Bool("tf-ready") {
		return runTFReady(c, a)
	}
	rows := Rows(c, c.ConfigPath(a))
	t := [][]string{{"", "CHECK", "STATE"}}
	fix := 0
	for _, r := range rows {
		if r.Level == "FIX" {
			fix++
		}
		t = append(t, []string{r.Level, r.What, r.Detail})
	}
	c.Printf("%s", cli.Table(t))
	if fix > 0 {
		c.Printf("\n%d thing(s) to fix before dmzd can manage this box.\n", fix)
		return 1
	}
	return 0
}

// networkdMissing reports that the family has systemd-networkd in a package of its own and the unit is not installed (Q-FED-4).
func networkdMissing(c *cli.Ctx, fam *distro.Family) bool {
	if fam == nil || fam.Networkd == "" {
		return false
	}
	return c.ExecRaw(10*time.Second, applyCmd("systemctl", "cat", "systemd-networkd.service")).Err != nil
}

// installHint is the install command line for the package that provides a missing tool, in the family's package manager and names. The tools are
// named by the Arch package that provides them, as the plan names packages (R-APPLY-43); an unsupported host gets Arch's hint.
func installHint(fam *distro.Family, tool string) string {
	if fam == nil {
		fam = distro.Arch
	}
	return fam.PM.Hint(fam.Names([]string{pkgOf(tool)}))
}

func pkgOf(tool string) string {
	return map[string]string{"nft": "nftables", "ip": "iproute2", "wg": "wireguard-tools", "conntrack": "conntrack-tools", "ethtool": "ethtool"}[tool]
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	if len(l) > 80 {
		l = l[:80]
	}
	return l
}

// ------------------------------------------------------------------ adopt

func discover(c *cli.Ctx) (*Net, error) {
	r := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "addr", "show"))
	if r.Err != nil {
		return nil, r.Err
	}
	routes := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "route", "show", "default")).Stdout
	resolv, _ := os.ReadFile(c.RP("/etc/resolv.conf"))
	// R-CLI-70: behind systemd-resolved, /etc/resolv.conf names only the stub (127.0.0.53, skipped by ParseNet); resolved's upstream servers are in its
	// own list. Without them a static WAN gets no DNS= and the box resolves through resolved's built-in public fallback (local KVM test 2026-11-22).
	if n, _ := ParseNet("", "[]", "[]", string(resolv), ""); n == nil || len(n.DNS) == 0 {
		if up, err := os.ReadFile(c.RP("/run/systemd/resolve/resolv.conf")); err == nil {
			resolv = append(append(resolv, '\n'), up...)
		}
	}
	host, _ := os.Hostname()
	if h := strings.TrimSpace(c.ExecRaw(5*time.Second, applyCmd("hostname")).Stdout); h != "" {
		host = h
	}
	ssh := ""
	if f := strings.Fields(c.Env("SSH_CONNECTION")); len(f) == 4 {
		ssh = f[2]
	}
	return ParseNet(host, r.Stdout, routes, string(resolv), ssh)
}

// DraftYAML is the draft gateway.yml of the network the box has now, with the notes `adopt` prints (read-only; `dmzctl bootstrap` writes it).
func DraftYAML(c *cli.Ctx) (string, []string, error) {
	n, err := discover(c)
	if err != nil {
		return "", nil, err
	}
	d := MakeDraft(n, c.Now().UTC().Format("2006-01-02"))
	return d.YAML, d.Notes, nil
}

// Managed reports whether dmzd already manages the interfaces: a takeover was confirmed on this box (the status file of R-CLI-54 says
// confirmed), NetworkManager is neither active nor enabled and systemd-networkd is active. The units alone are not proof: a fresh Arch install
// with systemd-networkd and no NetworkManager has them too, and bootstrap then skipped the takeover (report-51).
// Pending is true while a takeover waits for its `host confirm` (the dead-man timer is running).
func Managed(c *cli.Ctx) (managed, pending bool) {
	if unit(c, "is-active", Timer+".timer") == "active" {
		return false, true
	}
	if s, err := readStatus(c); err != nil || s.State != StConfirmed {
		return false, false
	}
	nm, en := unit(c, "is-active", "NetworkManager.service"), unit(c, "is-enabled", "NetworkManager.service")
	return nm != "active" && en != "enabled" && unit(c, "is-active", "systemd-networkd.service") == "active", false
}

func runAdopt(c *cli.Ctx, a *cli.Args) int {
	n, err := discover(c)
	if err != nil {
		return c.Fail(err)
	}
	for _, f := range []string{"wan", "lan"} { // R-CLI-70, Q-CLI-21: a role the admin names must be a NIC of this box
		if v := a.Str(f); v != "" {
			if _, ok := NICByNameOrMAC(n, v); !ok {
				return c.Failf("--%s %q is not a NIC of this box", f, v)
			}
		}
	}
	if w, l := a.Str("wan"), a.Str("lan"); w != "" && l != "" {
		x, _ := NICByNameOrMAC(n, w)
		y, _ := NICByNameOrMAC(n, l)
		if x.Name == y.Name {
			return c.Failf("--wan and --lan name the same NIC (%s)", x.Name)
		}
	}
	d := MakeDraftFor(n, c.Now().UTC().Format("2006-01-02"), a.Str("wan"), a.Str("lan"))
	path := c.ConfigPath(a)
	if a.Bool("write") {
		// R-CLI-101: on the default path the draft is written as the two files of the split layout; a path given with -c is one file as before
		split := a.Str("config") == "" && c.Env("DMZ_CONFIG") == ""
		dir := filepath.Dir(path)
		targets := []string{path}
		if split {
			targets = []string{filepath.Join(dir, config.LegacyFile), filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)}
		}
		exists := false
		for _, t := range targets {
			if _, err := os.Stat(t); err == nil {
				exists = true
			}
		}
		if exists && !a.Bool("force") {
			return c.Failf("%s exists: use --force to replace it, or omit --write to print the draft", strings.Join(targets, " or "))
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return c.Fail(err)
		}
		if exists { // R-CLI-55: the point before a replacing install
			restorepoint.Safe(c.Root(), "install", c.Now(), c.Stderr, restorepoint.Options{})
		}
		if split {
			np, mp, err := config.WritePair(dir, []byte(d.YAML), 0o640)
			if err != nil {
				return c.Fail(err)
			}
			if _, err := os.Stat(targets[0]); err == nil { // a replaced one-file configuration is kept beside the pair
				_ = os.Rename(targets[0], targets[0]+".bak-"+c.Now().Format("20060102"))
			}
			c.Printf("wrote %s and %s\n", np, mp)
		} else {
			if err := os.WriteFile(path, []byte(d.YAML), 0o640); err != nil {
				return c.Fail(err)
			}
			c.Printf("wrote %s\n", path)
		}
	} else {
		c.Printf("%s", d.YAML)
	}
	for _, note := range d.Notes {
		fmt.Fprintf(c.Stderr, "note: %s\n", note)
	}
	doc, err := config.Parse([]byte(d.YAML))
	if err == nil {
		_, err = model.Resolve(doc)
	}
	if err != nil {
		fmt.Fprintf(c.Stderr, "the draft does not validate yet: %v\n", err)
		return 1
	}
	fmt.Fprintln(c.Stderr, "the draft validates. Review it, then: dmzctl host takeover")
	return 0
}

// ------------------------------------------------------------------ takeover

// rollbackScript is written by every takeover (R-CLI-52). %s is "1" when systemd-networkd was already running before the takeover: the
// rollback then leaves it running (it had its own configuration) and only removes dmzd's files; NetworkManager is restored only when it is installed.
const rollbackScript = `#!/bin/sh
# Written by dmzctl host takeover. Runs when the takeover was not confirmed in time or failed: back to the state before it.
WAS_NETWORKD=%s
nft delete table inet dmz 2>/dev/null
nft delete table inet dmz-adopt 2>/dev/null
rm -f /etc/systemd/network/*-dmz-*.network /etc/systemd/network/*-dmz-*.netdev /etc/systemd/network/*-dmz-*.link
if [ "$WAS_NETWORKD" != 1 ]; then
  systemctl disable --now systemd-networkd.service systemd-networkd.socket 2>/dev/null
else
  networkctl reload 2>/dev/null
fi
if systemctl cat NetworkManager.service >/dev/null 2>&1; then
  systemctl unmask NetworkManager.service 2>/dev/null
  systemctl enable --now NetworkManager.service NetworkManager-dispatcher.service
fi
logger -t dmzctl "host takeover not confirmed or failed: previous network management restored"
`

// assembleRollbackScript is the whole script of one takeover: the network manager back, the saved addresses and routes, the suppressed services back,
// the firewall, the status file, then the exit status of the address restore. The status rewrite must come before that exit.
func assembleRollbackScript(was, renames, live string) string {
	return assembleRollbackScriptFor(nil, was, renames, live)
}

// assembleRollbackScriptFor is the script of a host of family fam (nil: Arch).
func assembleRollbackScriptFor(fam *distro.Family, was, renames, live string) string {
	return assembleRollbackScriptWith(fam, was, renames, live, nil)
}

// dropNewLinks is R-CLI-52 with report-180: before dmzd's networkd files go, the devices their .netdev files made that did not exist before the
// takeover are deleted. networkctl reload deletes no device, so dmzd's wan0 (VLAN 421 on the trunk) would stay and the previous network
// manager's own VLAN 421 (eth0.421) could not be made again: the kernel allows one VLAN id per parent. %s is the names of every link before.
const dropNewLinks = `BEFORE_LINKS=" %s "
for f in /etc/systemd/network/*-dmz-*.netdev; do
  [ -f "$f" ] || continue
  n=$(sed -n 's/^Name=//p' "$f" | head -1)
  case "$BEFORE_LINKS" in *" $n "*) ;; *) [ -n "$n" ] && [ -e "/sys/class/net/$n" ] && ip link del "$n" 2>/dev/null ;; esac
done
`

// dropNewLinksFor is dropNewLinks for the links before the takeover (names a shell word cannot carry are left out).
func dropNewLinksFor(before []string) string {
	var safe []string
	for _, n := range before {
		if safeName.MatchString(n) {
			safe = append(safe, n)
		}
	}
	return fmt.Sprintf(dropNewLinks, strings.Join(safe, " "))
}

// assembleRollbackScriptWith is assembleRollbackScriptFor that also deletes, on the way back, every device dmzd's .netdev files made that is not in
// before (the link names before the takeover); nil deletes none.
func assembleRollbackScriptWith(fam *distro.Family, was, renames, live string, before []string) string {
	base := fmt.Sprintf(rollbackScript, was)
	if fam != nil && len(fam.NetworkdSockets) > 0 {
		// Q-FED-4: Fedora's networkd has more sockets that start it again; the Arch script stays as it was
		base = strings.Replace(base, "systemd-networkd.service systemd-networkd.socket 2>/dev/null", "systemd-networkd.service systemd-networkd.socket "+strings.Join(fam.NetworkdSockets, " ")+" 2>/dev/null", 1)
	}
	// right after dmzd's .link files are gone, before networkd or NetworkManager is touched: the NIC names, then the kernel settings (IPv6 back on before
	// the network manager configures the links)
	const linkLine = "rm -f /etc/systemd/network/*-dmz-*.network /etc/systemd/network/*-dmz-*.netdev /etc/systemd/network/*-dmz-*.link\n"
	drop := ""
	if before != nil {
		drop = dropNewLinksFor(before)
	}
	base = strings.Replace(base, linkLine, drop+linkLine+restoreNetplan+renames+restoreHost, 1)
	// ifupdown's units right after the network manager step, before the addresses are checked (R-CLI-68)
	const nmDone = "logger -t dmzctl \"host takeover not confirmed or failed: previous network management restored\"\n"
	base = strings.Replace(base, nmDone, restoreIfupdown+nmDone, 1)
	// the addresses and routes right after the network manager, before the services and the firewall: nothing a service does may delay the way back
	// to the network (rig run 760: the script stalled in the service restore and the live restore at its end never ran). The exit status of the
	// live restore is the script's, after the status rewrite.
	return base + strings.TrimSuffix(live, "exit $RC\n") + restoreSuppressed + restoreFirewall + statusRolledBack + "exit $RC\n"
}

var nmUnits = []string{"NetworkManager.service", "NetworkManager-wait-online.service", "NetworkManager-dispatcher.service"}

// installedNM is the NetworkManager units that exist on this host.
func installedNM(c *cli.Ctx) []string {
	var have []string
	for _, u := range nmUnits {
		if c.ExecRaw(10*time.Second, applyCmd("systemctl", "cat", u)).Err == nil {
			have = append(have, u)
		}
	}
	return have
}

// stepApply is the apply step of the takeover: it names itself in failed when it fails.
func stepApply(c *cli.Ctx, path string, rename bool, failed, hint *string) bool {
	var seen bytes.Buffer
	c2 := *c
	c2.Stderr = io.MultiWriter(c.Stderr, &seen)
	if cli.ApplyConfig(&c2, path, applyOptsFor(rename)) != 0 {
		*failed = "applying the configuration"
		*hint = renameHint(seen.String(), rename)
		return false
	}
	return true
}

// applyOptsFor is the apply option set of the takeover: --rename-links is the apply's dmz_rename_links (R-LINK-5).
func applyOptsFor(rename bool) cli.ApplyOpts {
	// R-CLI-55: the takeover took its own point and waits for its own confirm, so the apply takes no point and records no last good
	o := cli.ApplyOpts{NoPoint: true, Unconfirmed: true}
	if rename {
		o.Vars = []string{"dmz_rename_links=true"}
	}
	return o
}

// renameHint is R-CLI-52 F7 (report-37): the first takeover of a box whose NICs have other names than the config's. The .link files only take effect at
// the next udev run, so the apply stops; the way forward is named here, not left to the apply's text. Empty when the output is another failure.
func renameHint(applyOutput string, rename bool) string {
	if rename || !strings.Contains(applyOutput, "not named as configured yet") {
		return ""
	}
	return "The NICs must be renamed to the names in the config. From the CONSOLE (each link drops briefly; the dead-man timer still protects the box), run:\n  sudo dmzctl host takeover --rename-links\nOr reboot, then run the takeover again."
}

// unreadableHint says what to do about a gateway.yml that cannot be read: a permission error is not a missing file.
func unreadableHint(path string) string {
	if _, err := os.Stat(path); err == nil || errors.Is(err, fs.ErrPermission) {
		return "run it with sudo: the file is readable by root only"
	}
	return "dmzctl host adopt --write first"
}

func runTakeover(c *cli.Ctx, a *cli.Args) int {
	window, err := strconv.Atoi(a.Str("window"))
	if err != nil || window < 1 || window > 60 {
		return c.Failf("--window must be 1 to 60 minutes")
	}
	path := c.ConfigPath(a)
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return c.Failf("%s: %v (%s)", path, err, unreadableHint(path))
	}
	if !a.Bool("internal") { // Q-WEB-13 1A: device names to MACs, once, in the foreground
		if code, ok := bindPlaceholders(c, path, cfg); !ok {
			return code
		}
	}
	m0, err := model.Resolve(cfg)
	if err != nil {
		return c.Failf("%s is not valid yet: %v", path, err)
	}
	// R-CLI-52 F1: the preflight of `host check`, before anything is changed. NetworkManager itself is what the takeover removes.
	var blockers []string
	for _, r := range Rows(c, path) {
		if r.Level == "FIX" && r.What != "NetworkManager" && r.What != "systemd-networkd" { // what the takeover removes, and what it installs (Q-FED-4)
			blockers = append(blockers, r.What+": "+r.Detail)
		}
	}
	// R-CLI-68: what competes is suppressed, except what the takeover must not or may not (a --keep'd unit that holds a needed port, a protected owner)
	if _, refuse := SuppressPlan(c, m0, Competitors, a.List("keep")); len(refuse) > 0 {
		blockers = append(blockers, refuse...)
	}
	if len(blockers) > 0 {
		return c.Failf("the takeover was not started, nothing was changed. Fix first (dmzctl host check):\n  %s", strings.Join(blockers, "\n  "))
	}
	if unit(c, "is-active", Timer+".timer") == "active" {
		return c.Failf("a takeover is already waiting for its confirm: dmzctl host confirm, or wait for the rollback")
	}
	m, _ := model.Resolve(cfg)
	if !a.Bool("internal") && c.Env(InlineEnv) == "" {
		return detach(c, a, path, window, m) // R-CLI-54
	}
	st := &Status{State: StRunning, Started: c.Now().Format(time.RFC3339), Addresses: ConfigAddresses(m),
		ConfirmDeadline: c.Now().Add(time.Duration(window) * time.Minute).Format(time.RFC3339)}
	if old, err := readStatus(c); err == nil && old.State == StRunning && a.Bool("internal") {
		st = old // the foreground command wrote it: keep its start and log
	}
	if st.Log == "" {
		st.Log = c.RP(LogDir + "/takeover-" + c.Now().Format("20060102-150405") + ".log")
	}
	_ = writeStatus(c, st)
	rc, state := doTakeover(c, a, path, window)
	if rc == 0 && state == StDone && a.Bool("auto-confirm") {
		rc, state = autoConfirm(c, m) // R-CLI-71
	}
	st.State, st.Finished = state, c.Now().Format(time.RFC3339)
	_ = writeStatus(c, st)
	return rc
}

// doTakeover is the work: arm the timer, change the network, roll back on a failed step. State is done, rolled-back or failed.
func doTakeover(c *cli.Ctx, a *cli.Args, path string, window int) (int, string) {
	script := c.RP(RollbackScript)
	if err := os.MkdirAll(filepath.Dir(script), 0o755); err != nil {
		return c.Fail(err), StFailed
	}
	// R-CLI-55: the restore point before the takeover, with the states of the NetworkManager units it disables; a failure never stops the takeover
	var nmState strings.Builder
	for _, u := range nmUnits {
		fmt.Fprintf(&nmState, "%s active=%s enabled=%s\n", u, unit(c, "is-active", u), unit(c, "is-enabled", u))
	}
	restorepoint.Safe(c.Root(), "takeover", c.Now(), c.Stderr, restorepoint.Options{Extra: map[string][]byte{"nm-units.txt": []byte(nmState.String())}})
	// the firewall and ssh units as they are now, for the rollback to restore and prove (owner, 2026-11-21)
	if err := saveBefore(c); err != nil {
		return c.Failf("cannot record the firewall before the takeover, nothing was changed: %v", err), StFailed
	}
	was := "0"
	if unit(c, "is-active", "systemd-networkd.service") == "active" {
		was = "1"
	}
	// R-CLI-64: the addresses and routes the box has now, saved before anything changes, restored by the rollback after the network manager is back.
	addrOut := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "addr", "show")).Stdout
	routes4 := c.ExecRaw(10*time.Second, applyCmd("ip", "-j", "route", "show")).Stdout
	live := liveRestore(addrOut, routes4, c.ExecRaw(10*time.Second, applyCmd("ip", "-6", "-j", "route", "show")).Stdout)
	if err := os.WriteFile(script, []byte(assembleRollbackScriptWith(distro.FromRoot(c.RP), was, renameBack(addrOut), live, linkNames(addrOut))), 0o755); err != nil {
		return c.Fail(err), StFailed
	}
	// R-CLI-52 F2: the live-restore part alone (the retry of the verified rollback) and the snapshot the way back is verified against, kept here and in a
	// file for `host rollback` run by another process
	if err := os.WriteFile(c.RP(LiveRestoreFile), []byte("#!/bin/sh\n"+live), 0o755); err != nil {
		return c.Fail(err), StFailed
	}
	snap := takeSnapshot(addrOut, routes4)
	if err := writeSnapshot(c, snap); err != nil {
		fmt.Fprintf(c.Stderr, "note: cannot save the snapshot of the addresses (%v): the rollback will not be verified from another process\n", err)
	}
	// the timer first: whatever happens next, the box comes back by itself
	arm := c.ExecRaw(15*time.Second, applyCmd("systemd-run", "--unit="+Timer, fmt.Sprintf("--on-active=%dm", window), "/bin/sh", RollbackScript))
	if arm.Err != nil {
		return c.Failf("cannot arm the dead-man timer, nothing was changed: %v", arm.Err), StFailed
	}
	adoptFlows(c)
	failed, hint := "", ""
	step := func(what string, argv ...string) bool {
		if r := c.ExecRaw(60*time.Second, applyCmd(argv...)); r.Err != nil {
			fmt.Fprintf(c.Stderr, "%s failed: %v\n", what, r.Err)
			failed = what
			return false
		}
		return true
	}
	// report-35: a box without NetworkManager (the check says "not active, not enabled") has no unit to disable; systemctl fails on a missing one
	nm := installedNM(c)
	fam := distro.FromRoot(c.RP)
	ok := stepInstallNetworkd(c, fam, &failed) && // Q-FED-4: while NetworkManager still serves this session
		(len(nm) == 0 || step("disabling NetworkManager", append([]string{"systemctl", "disable", "--now"}, nm...)...)) &&
		step("starting systemd-networkd", "systemctl", "enable", "--now", "systemd-networkd.service") &&
		stepSuppress(c, path, a.List("keep"), &failed) && // R-CLI-68: before the apply, so dnsdist can bind
		stepNetplan(c, &failed) && // R-CLI-68: netplan and cloud-init would name and configure the NICs again at the next boot
		stepApply(c, path, a.Bool("rename"), &failed, &hint) && dropAdopt(c) && stopIfupdownClientsOK(c) &&
		stepDNS(c, path, &failed) // R-CLI-67: dnsdist must hold port 53 now
	if !ok {
		// R-CLI-52 F2: a failed step rolls back at once, cancels the timer (or a retry is refused as "already waiting" and the timer would
		// undo a later success), and says whether the way back worked.
		fmt.Fprintf(c.Stderr, "the takeover failed at %q: rolling back to the previous network management now\n", failed)
		state := StRolledBack
		if !finishRollback(c, snap) { // synchronous and verified (R-CLI-52 F2)
			state = StFailed
		} else {
			fmt.Fprintln(c.Stderr, "rolled back; the timer is cancelled. Fix the cause above and run the takeover again.")
			if hint != "" {
				fmt.Fprintln(c.Stderr, hint)
			}
		}
		return 1, state
	}
	if a.Bool("auto-confirm") { // R-CLI-71: no second session; the box verifies itself next
		c.Println("\nThe interfaces are managed by dmzd now. Verifying the box before it confirms by itself.")
		return 0, StDone
	}
	deadline := c.Now().Add(time.Duration(window) * time.Minute).Format("15:04")
	c.Printf("\nThe interfaces are managed by dmzd now. Check that you can still reach the box (open a second session),\n"+
		"then run:  dmzctl host confirm\nWithout it the box returns to NetworkManager at %s.\n", deadline)
	return 0, StDone
}

// stepInstallNetworkd installs systemd-networkd where the family ships it apart from systemd (Q-FED-4), before anything is stopped, so that a failed install
// rolls back with the network untouched. Nothing to do when the unit is there or the family has it in systemd.
func stepInstallNetworkd(c *cli.Ctx, fam *distro.Family, failed *string) bool {
	if !networkdMissing(c, fam) {
		return true
	}
	fmt.Fprintf(c.Stderr, "installing %s (%s)\n", fam.Networkd, fam.PM.Name)
	if r := c.ExecRaw(10*time.Minute, applyCmd(fam.PM.InstallArgv([]string{fam.Networkd})...)); r.Err != nil {
		fmt.Fprintf(c.Stderr, "installing %s failed: %v\n", fam.Networkd, r.Err)
		*failed = "installing " + fam.Networkd
		return false
	}
	return true
}

// runRollback is R-CLI-53: undo a takeover that waits for its confirm now, without waiting for the dead-man timer. It runs the rollback script (the network
// manager, then the saved addresses of R-CLI-64), cancels the timer and says whether it worked. It holds the apply lock (R-APPLY-54).
func runRollback(c *cli.Ctx, a *cli.Args) int {
	if unit(c, "is-active", Timer+".timer") != "active" {
		c.Println("nothing to roll back: no takeover is waiting for its confirm. A change that was confirmed is undone with `dmzctl restore`.")
		return 0
	}
	release, err := apply.OSFS{Root: c.Env("DMZ_ROOT")}.Lock(apply.LockPath, false)
	if err != nil {
		return c.Fail(err)
	}
	defer release()
	if !finishRollback(c, readSnapshot(c)) { // synchronous and verified (R-CLI-53)
		setStatusState(c, StFailed)
		return 1
	}
	c.Println("rolled back: the previous network management, addresses and routes are back; the timer is cancelled.")
	return 0
}

func runConfirm(c *cli.Ctx, _ *cli.Args) int { return confirm(c, true) }

// confirm is `host confirm`; the auto-confirm of R-CLI-71 calls it with scheduleRemoval false (provisioning keeps the installer account until provisioning ends).
func confirm(c *cli.Ctx, scheduleRemoval bool) int {
	if unit(c, "is-active", Timer+".timer") != "active" {
		return c.Failf("no takeover is waiting for its confirm (it was confirmed, or it already rolled back)")
	}
	// R-CLI-52 F3: never keep a takeover whose network manager is not running: the timer stays and rolls it back
	if unit(c, "is-active", "systemd-networkd.service") != "active" {
		return c.Failf("systemd-networkd is not running, so the takeover is not confirmed (the timer stays and will roll back): look at `systemctl status systemd-networkd`")
	}
	for _, u := range []string{Timer + ".timer", Timer + ".service"} {
		c.ExecRaw(15*time.Second, applyCmd("systemctl", "stop", u))
	}
	restorepoint.Safe(c.Root(), restorepoint.ReasonConfirm, c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55: the confirmed state is the last good
	maskSuppressed(c)                                                                                  // R-CLI-68
	if scheduleRemoval {
		defer installer.ScheduleRemoval(c, installer.RemovalDelay) // R-SEC-44: runs after the confirm lines below
	}
	setStatusState(c, StConfirmed) // R-CLI-54
	enableDmzd(c)                  // R-CLI-72
	if len(installedNM(c)) == 0 {
		c.Println("Confirmed. dmzd manages the interfaces (NetworkManager is not installed).")
		return 0
	}
	if r := c.ExecRaw(30*time.Second, applyCmd(append([]string{"systemctl", "mask"}, nmUnits[0], nmUnits[2])...)); r.Err != nil {
		fmt.Fprintf(c.Stderr, "note: could not mask NetworkManager: %v\n", r.Err)
	}
	c.Println("Confirmed. NetworkManager is masked; dmzd manages the interfaces.")
	return 0
}

// SysctlRows is the Q-CFG-4 doctor row: the dangerous sysctl keys in effect. Both rows are warn: FIX would fail `host check` and a dangerous key never
// blocks (Q-CFG-4 rule 3). A critical one (a core feature) is marked CRITICAL in its own row. No row when there are none.
func SysctlRows(m *model.Model) []Row {
	act := sysctl.ActiveDangerous(m.Sysctl, m.SysctlAlerts)
	var crit, warn []string
	for _, a := range act {
		s := fmt.Sprintf("%s=%v", a.Key, a.Value)
		if a.Severity == sysctl.SevCritical {
			crit = append(crit, s)
		} else {
			warn = append(warn, s)
		}
	}
	var rows []Row
	if len(crit) > 0 {
		rows = append(rows, Row{"warn", "sysctl", "CRITICAL: dangerous override of a core feature in effect: " + strings.Join(crit, ", ")})
	}
	if len(warn) > 0 {
		rows = append(rows, Row{"warn", "sysctl", "dangerous override in effect: " + strings.Join(warn, ", ")})
	}
	return rows
}

// foreignDmzFiles is the networkd files named like dmzd's (*-dmz-*.network, .netdev, .link) whose first line is not dmzd's banner: hand-written files the
// rollback script's glob would delete (report-86).
func foreignDmzFiles(c *cli.Ctx) []string {
	var out []string
	for _, ext := range []string{"network", "netdev", "link"} {
		m, _ := filepath.Glob(c.RP("/etc/systemd/network/*-dmz-*." + ext))
		for _, p := range m {
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			if first, _, _ := strings.Cut(string(b), "\n"); !strings.HasPrefix(first, "# dmzd") {
				out = append(out, filepath.Base(p))
			}
		}
	}
	sort.Strings(out)
	return out
}
