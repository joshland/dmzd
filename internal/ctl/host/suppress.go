// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CLI-68 (Q-CLI-16): the takeover suppresses what competes with dmzd. The table below is the whole list, decided from the configuration.

// Competitor is one unit that competes with a feature of the configuration.
type Competitor struct {
	Unit    string
	Why     string // what it would do
	Feature string // network, firewall (always), dns, dhcp, time, routing (when the configuration turns it on)
	// KeepRunning: disabled, never stopped, and masked on confirm. Debian's ifupdown: stopping networking.service runs `ifdown -a`, which takes
	// the addresses (the management session's too) away before networkd has them; ifup@.service is the template its udev rule starts at boot.
	KeepRunning bool
}

// Competitors is the one table of units the takeover stops, disables and (on confirm) masks. NetworkManager has its own steps (R-CLI-52); netctl stays a FIX row (its profiles are instances, stopped with `netctl stop-all`).
var Competitors = []Competitor{
	{"connman.service", "it manages the network interfaces", "network", false},
	// Debian's ifupdown (Q-PKG-9): /etc/network/interfaces at boot, and per interface from udev
	{"networking.service", "it configures /etc/network/interfaces at boot (ifupdown); disabled, not stopped: a stop runs ifdown -a", "network", true},
	{"ifup@.service", "udev starts it at boot for each allow-hotplug interface of /etc/network/interfaces (ifupdown); masked on confirm", "network", true},
	{"wicd.service", "it manages the network interfaces", "network", false},
	// Arch's own ways of configuring an interface (Q-CLI-21 option 3, owner 2026-12-05: "comprehensively disable other sources of network configuration"):
	// the DHCP client of a stock install, and the wireless daemons that bring links up and take addresses
	{"dhcpcd.service", "it takes addresses and routes on the interfaces", "network", false},
	{"iwd.service", "it manages wireless links and can run its own DHCP client", "network", false},
	{"wpa_supplicant.service", "it manages wireless links", "network", false},
	{"firewalld.service", "it manages the firewall rules", "firewall", false},
	{"ufw.service", "it manages the firewall rules", "firewall", false},
	{"iptables.service", "it loads iptables rules next to dmzd's nftables", "firewall", false},
	{"ip6tables.service", "it loads ip6tables rules next to dmzd's nftables", "firewall", false},
	{"shorewall.service", "it manages the firewall rules", "firewall", false},
	// the sockets first: systemd-resolved is socket-activated, so a client (systemd-networkd) would start it again as soon as the service is stopped and its stub would
	// take port 53 back from dnsdist (rig run 729). Each is stopped and disabled here, masked on confirm, started again by the rollback, like the service.
	{"systemd-resolved-varlink.socket", "it starts systemd-resolved again when a client asks (dns is on)", "dns", false},
	{"systemd-resolved-monitor.socket", "it starts systemd-resolved again when a client asks (dns is on)", "dns", false},
	{"systemd-resolved.socket", "it starts systemd-resolved again when a client asks (dns is on)", "dns", false},
	{"systemd-resolved.service", "its stub holds port 53 and it owns /etc/resolv.conf (dns is on)", "dns", false},
	{"dnsmasq.service", "it would hold port 53 (dns is on)", "dns", false},
	{"unbound.service", "it would hold port 53 (dns is on)", "dns", false},
	{"named.service", "it would hold port 53 (dns is on)", "dns", false},
	{"bind9.service", "it would hold port 53 (dns is on)", "dns", false},
	{"pdns.service", "it would hold port 53 (dns is on)", "dns", false},
	{"pdns-recursor.service", "it would hold port 53 (dns is on)", "dns", false},
	{"stubby.service", "it would hold port 53 (dns is on)", "dns", false},
	{"dhcpd4.service", "it would serve DHCP on udp 67 (dhcp is on)", "dhcp", false},
	{"dhcpd.service", "it would serve DHCP on udp 67 (dhcp is on)", "dhcp", false},
	{"isc-dhcp-server.service", "it would serve DHCP on udp 67 (dhcp is on)", "dhcp", false},
	{"dnsmasq.service", "it would serve DHCP on udp 67 (dhcp is on)", "dhcp", false},
	{"systemd-timesyncd.service", "a second NTP client next to chrony (the time service is on)", "time", false},
	// it waits for timesyncd's "synchronised" signal; with timesyncd gone that never comes and the boot never reaches time-sync.target (sshd waits)
	{"systemd-time-wait-sync.service", "it waits for systemd-timesyncd, which chrony replaces: the boot would never reach time-sync.target (the time service is on)", "time", false},
	{"ntpd.service", "a second NTP daemon next to chrony (the time service is on)", "time", false},
	{"ntp.service", "a second NTP daemon next to chrony (the time service is on)", "time", false},
	{"openntpd.service", "a second NTP daemon next to chrony (the time service is on)", "time", false},
	{"frr.service", "a second routing daemon next to bird (routing is on)", "routing", false},
	{"quagga.service", "a second routing daemon next to bird (routing is on)", "routing", false},
}

// protectedUnits and protectedProcs are what the takeover never touches (R-CLI-68): ssh and the management session, dmzd's own units and every service the plan
// renders. Patterns are path.Match patterns.
var protectedUnits = []string{"sshd.service", "sshd.socket", "sshd@*", "ssh.service", "ssh.socket", "dmz-*", "dmzd*", "systemd-networkd*", "systemd-journald*", "systemd-udevd*",
	"dnsdist*", "kea-*", "knot-resolver*", "kresd@*", "chrony*", "bird*", "keepalived*", "conntrackd*", "nftables.service", "wg-quick@*", "dbus*", "init.scope", "user@*", "session-*"}
var protectedProcs = []string{"sshd", "ssh", "dnsdist", "kea-dhcp4", "kea-dhcp-ddns", "kea-ctrl-agent", "chronyd", "bird", "keepalived", "conntrackd", "systemd-network",
	"systemd", "init", "dmzd*", "dmzctl", "dmz-*", "kresd", "knot*"}

func matchAny(pats []string, s string) bool {
	for _, p := range pats {
		if ok, _ := path.Match(p, s); ok {
			return true
		}
	}
	return false
}

// ProtectedUnit is whether the takeover must never stop a unit; ProtectedProc the same for a process name (as ss shows it).
func ProtectedUnit(u string) bool { return matchAny(protectedUnits, u) }

// ProtectedProc is ProtectedUnit for a process name.
func ProtectedProc(p string) bool { return matchAny(protectedProcs, p) }

// Features is what the configuration turns on: the keys of Competitor.Feature that apply.
func Features(m *model.Model) map[string]bool {
	f := map[string]bool{"network": true, "firewall": true}
	for _, l := range m.Lans {
		f["dns"] = f["dns"] || l.Dns.Enabled
		f["dhcp"] = f["dhcp"] || l.Dhcp.Enabled
	}
	f["time"] = m.Time != nil
	f["routing"] = m.UsesBird() || m.Routing != nil
	return f
}

var featurePort = map[string]int{"dns": 53, "dhcp": 67, "time": 123, "routing": 179}

// Item is one thing the takeover suppresses: a unit, or (Process) a plain process killed with TERM then KILL.
type Item struct {
	Unit       string `json:"unit,omitempty"`
	Process    bool   `json:"process,omitempty"`
	Name       string `json:"name,omitempty"`
	Pid        int    `json:"pid,omitempty"`
	WasActive  bool   `json:"was_active"`
	WasEnabled bool   `json:"was_enabled"`
	WasMasked  bool   `json:"was_masked"`
	// KeepRunning: disabled, not stopped (Competitor.KeepRunning)
	KeepRunning bool   `json:"keep_running,omitempty"`
	When        string `json:"when"`
	Reason      string `json:"reason"`
}

// SuppressPlan decides what to suppress (read-only: systemctl cat/is-active/is-enabled, ss, ps through the runner). refuse says what cannot be suppressed.
func SuppressPlan(c *cli.Ctx, m *model.Model, table []Competitor, keep []string) (items []Item, refuse []string) {
	feats := Features(m)
	kept := map[string]bool{}
	for _, k := range keep {
		kept[k] = true
		kept[strings.TrimSuffix(k, ".service")+".service"] = true
	}
	now := c.Now().Format(time.RFC3339)
	seen := map[string]bool{}
	for _, t := range table {
		if !feats[t.Feature] || seen[t.Unit] || kept[t.Unit] || ProtectedUnit(t.Unit) {
			continue
		}
		seen[t.Unit] = true
		if c.ExecRaw(10*time.Second, applyCmd("systemctl", "cat", t.Unit)).Err != nil {
			continue
		}
		en := unit(c, "is-enabled", t.Unit)
		active := unit(c, "is-active", t.Unit) == "active"
		inUse := active || en == "enabled"
		if t.Unit == "ifup@.service" { // a template udev starts: in use where ifupdown is (networking.service recorded above)
			inUse = seenItem(items, "networking.service")
		}
		if en == "masked" || !inUse {
			continue // already suppressed, or not in use: no noise
		}
		items = append(items, Item{Unit: t.Unit, WasActive: active, WasEnabled: en == "enabled", When: now, Reason: t.Why, KeepRunning: t.KeepRunning})
	}
	// every other owner of a port dmzd needs
	self := []int{1, os.Getpid(), os.Getppid()}
	for _, f := range []string{"dns", "dhcp", "time", "routing"} {
		if !feats[f] {
			continue
		}
		port := featurePort[f]
		out := strings.TrimSpace(c.ExecRaw(10*time.Second, applyCmd("ss", "-H", "-lunpt", fmt.Sprintf("sport = :%d", port))).Stdout)
		for _, l := range ParseListenersOn(out, port) {
			key := fmt.Sprint("pid", l.Pid)
			if l.Proc == "" || ProtectedProc(l.Proc) || seen[key] {
				continue
			}
			u := UnitOfPid(c, l.Pid)
			if u != "" && seen[u] {
				continue // a unit already in the plan (its process is stopped with it)
			}
			if kept[u] || (u != "" && kept[strings.TrimSuffix(u, ".service")]) {
				refuse = append(refuse, fmt.Sprintf("port %d: %s (pid %d, unit %s) is kept by --keep and holds the port dmzd needs (%s)", port, l.Proc, l.Pid, u, f))
				continue
			}
			if u != "" && ProtectedUnit(u) {
				refuse = append(refuse, fmt.Sprintf("port %d: %s (pid %d, unit %s) holds the port dmzd needs (%s) and is never stopped by the takeover", port, l.Proc, l.Pid, u, f))
				continue
			}
			selfHolder := false
			for _, p := range self {
				selfHolder = selfHolder || l.Pid == p
			}
			if selfHolder {
				refuse = append(refuse, fmt.Sprintf("port %d: pid %d is the takeover itself, its parent or init and holds the port", port, l.Pid))
				continue
			}
			seen[key] = true
			if u != "" {
				seen[u] = true
				items = append(items, Item{Unit: u, WasActive: true, WasEnabled: unit(c, "is-enabled", u) == "enabled", When: now,
					Reason: fmt.Sprintf("it holds port %d (%s is on)", port, f)})
			} else {
				items = append(items, Item{Process: true, Name: l.Proc, Pid: l.Pid, When: now,
					Reason: fmt.Sprintf("it holds port %d (%s is on); it is not a unit, so it is killed and the rollback does not restart it", port, f)})
			}
		}
	}
	return items, refuse
}

// UnitOfPid is the systemd service unit of a process ("" when it has none or runs in a login session scope).
func UnitOfPid(c *cli.Ctx, pid int) string {
	u := strings.TrimSpace(c.ExecRaw(5*time.Second, applyCmd("ps", "-o", "unit=", "-p", strconv.Itoa(pid))).Stdout)
	if u == "" || u == "-" || strings.HasSuffix(u, ".scope") || strings.HasSuffix(u, ".slice") {
		return ""
	}
	return u
}

const (
	// ManifestFile records what the takeover suppressed (unit, was_active, was_enabled, was_masked, when, reason).
	ManifestFile = "/var/lib/dmz/takeover-suppressed.json"
	// UnitsFile is the same for the rollback script, one line per unit: UNIT ACTIVE ENABLED MASKED.
	UnitsFile = "/var/lib/dmz/takeover-suppressed.units"
)

// restoreSuppressed is the part of the rollback script that undoes the suppression (R-CLI-68), appended to rollbackScript. Processes are never restarted.
const restoreSuppressed = `if [ -s /var/lib/dmz/takeover-suppressed.units ]; then
  systemctl stop dnsdist.service 2>/dev/null
  while read -r U ACT EN MASK; do
    [ -n "$U" ] || continue
    systemctl cat "$U" >/dev/null 2>&1 || continue
    [ "$MASK" = 1 ] && systemctl unmask "$U" 2>/dev/null
    [ "$EN" = 1 ] && systemctl enable "$U" 2>/dev/null
    [ "$ACT" = 1 ] && systemctl start --no-block "$U" 2>/dev/null
  done < /var/lib/dmz/takeover-suppressed.units
  rm -f /var/lib/dmz/takeover-suppressed.units
  logger -t dmzctl "host takeover: the suppressed services are restored (enabled and started again as they were)"
fi
`

func seenItem(items []Item, u string) bool {
	for _, it := range items {
		if it.Unit == u {
			return true
		}
	}
	return false
}

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

func writeManifest(c *cli.Ctx, items []Item) error {
	if err := os.MkdirAll(filepath.Dir(c.RP(ManifestFile)), 0o755); err != nil {
		return err
	}
	js, _ := json.MarshalIndent(items, "", "  ")
	var units strings.Builder
	for _, it := range items {
		if !it.Process {
			fmt.Fprintf(&units, "%s %s %s %s\n", it.Unit, b01(it.WasActive), b01(it.WasEnabled), b01(it.WasMasked))
		}
	}
	if err := os.WriteFile(c.RP(ManifestFile), js, 0o644); err != nil {
		return err
	}
	return os.WriteFile(c.RP(UnitsFile), []byte(units.String()), 0o644)
}

// ReadManifest is the suppressed items of the last takeover (nil when none).
func ReadManifest(c *cli.Ctx) []Item {
	var items []Item
	b, err := os.ReadFile(c.RP(ManifestFile))
	if err != nil || json.Unmarshal(b, &items) != nil {
		return nil
	}
	return items
}

// killWait is the pause between the looks at a TERMed process (up to 5); tests set it to zero.
var killWait = time.Second

// stepSuppress is the suppression step of the takeover (R-CLI-68): after the timer is armed, before the apply. It names itself in failed.
func stepSuppress(c *cli.Ctx, path string, keep []string, failed *string) bool {
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return true
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return true
	}
	items, _ := SuppressPlan(c, m, Competitors, keep)
	// the manifest first: a step that fails half way is still undone by the rollback (the script skips what does not exist)
	if err := writeManifest(c, items); err != nil {
		fmt.Fprintf(c.Stderr, "cannot write %s: %v\n", ManifestFile, err)
		*failed = "recording what the takeover suppresses"
		return false
	}
	for _, it := range items {
		if it.Process {
			if !killProcess(c, it) {
				*failed = fmt.Sprintf("stopping %s (pid %d)", it.Name, it.Pid)
				return false
			}
			c.Printf("killed %s (pid %d): %s\n", it.Name, it.Pid, it.Reason)
			continue
		}
		if it.Unit == "systemd-resolved.service" && it.WasActive { // keep the box resolving until dnsdist answers (the apply does the same, R-APPLY-39)
			c.ExecRaw(10*time.Second, apply.Cmd{Shell: `if [ -L /etc/resolv.conf ] && [ -s /run/systemd/resolve/resolv.conf ]; then cp /run/systemd/resolve/resolv.conf /etc/resolv.conf.dmz-new && mv -f /etc/resolv.conf.dmz-new /etc/resolv.conf; fi`})
		}
		if it.KeepRunning { // disabled only (a template or a static unit has nothing to disable); masked on confirm
			if it.WasEnabled {
				c.ExecRaw(60*time.Second, applyCmd("systemctl", "disable", it.Unit))
			}
			c.Printf("suppressed %s at boot: %s\n", it.Unit, it.Reason)
			continue
		}
		if r := c.ExecRaw(60*time.Second, applyCmd("systemctl", "disable", "--now", it.Unit)); r.Err != nil {
			fmt.Fprintf(c.Stderr, "stopping %s failed: %v\n", it.Unit, r.Err)
			*failed = "stopping " + it.Unit
			return false
		}
		c.Printf("suppressed %s: %s\n", it.Unit, it.Reason)
	}
	return true
}

// killProcess is SIGTERM, up to 5 looks, then SIGKILL.
func killProcess(c *cli.Ctx, it Item) bool {
	pid := strconv.Itoa(it.Pid)
	if r := c.ExecRaw(10*time.Second, applyCmd("kill", "-TERM", pid)); r.Err != nil {
		return false
	}
	for i := 0; i < 5; i++ {
		if c.ExecRaw(5*time.Second, applyCmd("kill", "-0", pid)).Err != nil {
			return true // gone
		}
		time.Sleep(killWait)
	}
	return c.ExecRaw(10*time.Second, applyCmd("kill", "-KILL", pid)).Err == nil
}

// maskSuppressed is what `host confirm` does (R-CLI-68): mask exactly the units of the manifest, so a package update or a reboot does not bring them back. The
// units list is retired: a later rollback must not restore a confirmed takeover.
func maskSuppressed(c *cli.Ctx) {
	var units []string
	for _, it := range ReadManifest(c) {
		if !it.Process && it.Unit != "" {
			units = append(units, it.Unit)
		}
	}
	_ = os.Remove(c.RP(UnitsFile))
	if len(units) == 0 {
		return
	}
	if r := c.ExecRaw(30*time.Second, applyCmd(append([]string{"systemctl", "mask"}, units...)...)); r.Err != nil {
		fmt.Fprintf(c.Stderr, "note: could not mask %s: %v\n", strings.Join(units, ", "), r.Err)
		return
	}
	c.Printf("Masked the suppressed services so an update or a reboot does not bring them back: %s\n", strings.Join(units, ", "))
}
