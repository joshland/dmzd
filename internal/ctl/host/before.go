// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// R-CLI-52 F2, R-CLI-53, R-CLI-64 (owner, 2026-11-21: "if we have ssh allowed, and takeover fails, we should ensure that ssh is still allowed after a failed
// setup"): the apply enables nftables.service with a drop-in that loads the hold ruleset and rewrites /etc/nftables.conf, so a failed or rolled-back takeover
// would load the hold ruleset at the next boot and cut ssh from the WAN side. Before anything changes the takeover records the firewall and the units that
// carry ssh in BeforeDir; the rollback script restores them and the Go verification proves ssh is as it was.
const (
	BeforeDir     = "/var/lib/dmz/takeover-before"
	dropinDir     = "/etc/systemd/system/nftables.service.d"
	nftablesConf  = "/etc/nftables.conf"
	beforeUnits   = "units.txt"
	beforeIfup    = "ifupdown.units" // the ifupdown units active before (networking.service, ifup@IF.service): restarted by the rollback
	beforeRuleset = "nft-ruleset.txt"
	beforeDropins = "nftables-dropins.txt"
	beforeConf    = "nftables.conf"
	beforeNoConf  = "nftables.conf.absent"
	beforeSysctl  = "sysctl.txt"     // `sysctl -a` before the takeover: the rollback puts back each key dmzd's sysctl file set
	beforeFiles   = "host-files.txt" // which of hostFiles existed before: the others are dmzd's and go with the rollback
	beforeResLink = "resolv.link"    // /etc/resolv.conf was a symlink to this target (the resolved stub, usually)
	beforeResConf = "resolv.conf"    // or a regular file with this content
)

// hostFiles are the files the apply installs outside the network and firewall that change the host at boot (local KVM test 2026-11-22: after a rollback
// the box kept net.ipv4.ip_forward=1 with no firewall, IPv6 off on every interface, and dmz-nic-tune.service enabled).
var hostFiles = []string{"/etc/sysctl.d/90-dmz.conf", "/etc/modules-load.d/dmz.conf", "/etc/systemd/system/dmz-nic-tune.service"}

// beforeUnitList are the units whose state is recorded: the firewall loaders and ssh.
var beforeUnitList = []string{"nftables.service", "sshd.service", "sshd.socket", "iptables.service", "ip6tables.service", "firewalld.service", "ufw.service",
	"chronyd.service", "dmz-nic-tune.service", "systemd-resolved.service", "chrony.service", "ssh.service", // the last two: Debian's names (R-APPLY-3)
	"kea-dhcp4.service", "kea-dhcp4-server.service", "dnsdist.service"} // dmzd's daemons the apply starts: stopped by the rollback when they were off before

// saveBefore records what the takeover is about to change on the firewall and at boot. It returns an error only when the directory cannot be written.
func saveBefore(c *cli.Ctx) error {
	d := c.RP(BeforeDir)
	_ = os.RemoveAll(d)
	if err := os.MkdirAll(d, 0o700); err != nil {
		return err
	}
	put := func(name, content string) error { return os.WriteFile(filepath.Join(d, name), []byte(content), 0o600) }
	if err := put(beforeRuleset, c.ExecRaw(15*time.Second, applyCmd("nft", "list", "ruleset")).Stdout); err != nil {
		return err
	}
	if b, err := os.ReadFile(c.RP(nftablesConf)); err == nil {
		if err := put(beforeConf, string(b)); err != nil {
			return err
		}
	} else if err := put(beforeNoConf, "nftables.conf did not exist before the takeover\n"); err != nil {
		return err
	}
	if err := put(beforeSysctl, c.ExecRaw(15*time.Second, applyCmd("sysctl", "-a")).Stdout); err != nil {
		return err
	}
	// R-APPLY-40 replaces /etc/resolv.conf and disables systemd-resolved when the config names WAN DNS servers: the rollback puts both back
	if t, err := os.Readlink(c.RP("/etc/resolv.conf")); err == nil {
		if err := put(beforeResLink, t+"\n"); err != nil {
			return err
		}
	} else if b, err := os.ReadFile(c.RP("/etc/resolv.conf")); err == nil {
		if err := put(beforeResConf, string(b)); err != nil {
			return err
		}
	}
	var had []string
	for _, f := range hostFiles {
		if _, err := os.Lstat(c.RP(f)); err == nil {
			had = append(had, f)
		}
	}
	if err := put(beforeFiles, strings.Join(had, "\n")+"\n"); err != nil {
		return err
	}
	var units strings.Builder
	for _, u := range beforeUnitList {
		act, en := unit(c, "is-active", u), unit(c, "is-enabled", u)
		fmt.Fprintf(&units, "%s %s %s\n", u, dash(act), dash(en))
	}
	if err := put(beforeUnits, units.String()); err != nil {
		return err
	}
	if ifup := ifupdownActive(c); len(ifup) > 0 {
		if err := put(beforeIfup, strings.Join(ifup, "\n")+"\n"); err != nil {
			return err
		}
	}
	var drop []string
	if es, err := os.ReadDir(c.RP(dropinDir)); err == nil {
		for _, e := range es {
			drop = append(drop, dropinDir+"/"+e.Name())
		}
	}
	sort.Strings(drop)
	return put(beforeDropins, strings.Join(drop, "\n")+"\n")
}

func dash(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return "-"
}

// restoreFirewall is the part of the rollback script that puts the firewall at boot and now back as saveBefore found it: the drop-ins the takeover created
// go, nftables.conf comes back (or goes if it did not exist), nftables.service gets its recorded enabled state, and the recorded live ruleset is loaded again
// when the current one differs (an empty recorded ruleset: none is left). No saved directory, no change.
const restoreFirewall = `B=/var/lib/dmz/takeover-before
if [ -d "$B" ]; then
  for F in /etc/systemd/system/nftables.service.d/*; do
    [ -e "$F" ] || continue
    grep -qxF "$F" "$B/nftables-dropins.txt" 2>/dev/null || rm -f "$F"
  done
  if [ -f "$B/nftables.conf" ]; then cp -p "$B/nftables.conf" /etc/nftables.conf; elif [ -f "$B/nftables.conf.absent" ]; then rm -f /etc/nftables.conf; fi
  while read -r U ACT EN; do
    [ "$U" = nftables.service ] || continue
    if [ "$EN" = enabled ]; then systemctl enable nftables.service 2>/dev/null; else systemctl disable nftables.service 2>/dev/null; fi
  done < "$B/units.txt"
  systemctl daemon-reload 2>/dev/null
  if ! nft list ruleset 2>/dev/null | cmp -s - "$B/nft-ruleset.txt"; then
    if [ -s "$B/nft-ruleset.txt" ]; then
      { echo "flush ruleset"; cat "$B/nft-ruleset.txt"; } | nft -f - 2>/dev/null
    else
      nft flush ruleset 2>/dev/null
    fi
  fi
  logger -t dmzctl "host takeover: the firewall and nftables.service are back as they were before the takeover"
fi
`

// restoreHost is the part of the rollback script that undoes the host settings of the apply, before the network manager returns: each kernel key of
// dmzd's sysctl file gets its value from before the takeover (forwarding off again, IPv6 on again), and dmzd's sysctl, module and NIC-tuning files go
// unless they existed before; chrony, Kea and dnsdist (under each family's unit name) are stopped and disabled when they were neither active nor enabled
// before, or not installed, except chrony when its package removed a systemd-timesyncd the takeover suppressed (Debian) (bed 2026-12-15: a rolled-back Debian box kept chrony, which conflicts with the restored timesyncd, and Kea, which would serve
// dmzd's DHCP on a LAN NIC the old network manager gives its static address back); /etc/resolv.conf (symlink or file) and
// systemd-resolved's enabled and active state come back (R-APPLY-40 replaced and disabled them). No saved directory, no change.
const restoreHost = `B=/var/lib/dmz/takeover-before
if [ -f "$B/sysctl.txt" ]; then
  if [ -f /etc/sysctl.d/90-dmz.conf ] && ! grep -qxF /etc/sysctl.d/90-dmz.conf "$B/host-files.txt" 2>/dev/null; then
    sed -n 's/^[[:space:]]*\([A-Za-z0-9_.-]*\)[[:space:]]*=.*/\1/p' /etc/sysctl.d/90-dmz.conf | while read -r K; do
      V=$(grep -m1 "^$K = " "$B/sysctl.txt" | sed 's/^[^=]*= //')
      [ -n "$V" ] && sysctl -q -w "$K=$V" 2>/dev/null
    done
  fi
  if ! grep -qxF /etc/systemd/system/dmz-nic-tune.service "$B/host-files.txt" 2>/dev/null; then
    systemctl disable dmz-nic-tune.service 2>/dev/null
  fi
  for F in /etc/sysctl.d/90-dmz.conf /etc/modules-load.d/dmz.conf /etc/systemd/system/dmz-nic-tune.service; do
    grep -qxF "$F" "$B/host-files.txt" 2>/dev/null || rm -f "$F"
  done
  for U in chrony.service chronyd.service kea-dhcp4-server.service kea-dhcp4.service dnsdist.service; do
    grep -qxE "$U inactive (disabled|not-found|-)" "$B/units.txt" 2>/dev/null || continue
    case $U in chrony*)
      # Debian: installing chrony removed systemd-timesyncd; without chrony the box would have no time client at all
      if grep -q '^systemd-timesyncd.service ' /var/lib/dmz/takeover-suppressed.units 2>/dev/null && ! systemctl cat systemd-timesyncd.service >/dev/null 2>&1; then
        [ -z "$KEPT" ] && logger -t dmzctl "host takeover: chrony keeps running: its package replaced systemd-timesyncd, the time client of before"
        KEPT=1; continue
      fi;;
    esac
    systemctl disable --now "$U" 2>/dev/null
  done
  if [ -s "$B/resolv.link" ]; then
    ln -sfn "$(cat "$B/resolv.link")" /etc/resolv.conf
  elif [ -f "$B/resolv.conf" ]; then
    cp "$B/resolv.conf" /etc/resolv.conf.dmz-new && mv -f /etc/resolv.conf.dmz-new /etc/resolv.conf
  fi
  while read -r U ACT EN; do
    [ "$U" = systemd-resolved.service ] || continue
    [ "$EN" = enabled ] && systemctl enable systemd-resolved.service 2>/dev/null
    # report-107: dmzd's dnsdist still holds port 53 here (restoreSuppressed stops it later); a resolved started now finds 127.0.0.53:53 taken,
    # turns its stub off for good and the box is left with resolv.conf pointing at a stub that does not answer
    [ "$ACT" = active ] && { systemctl stop dnsdist.service 2>/dev/null; systemctl start systemd-resolved.service 2>/dev/null; }
  done < "$B/units.txt"
  logger -t dmzctl "host takeover: the kernel settings and boot files of the apply are back as they were before the takeover"
fi
`

var (
	tableLine = regexp.MustCompile(`^table (\S+) (\S+) \{`)
	dropHook  = regexp.MustCompile(`hook input .*policy drop`)
)

// dropTables are the tables of an `nft list ruleset` listing that have an input hook with policy drop ("family name").
func dropTables(ruleset string) map[string]bool {
	out := map[string]bool{}
	cur := ""
	for _, ln := range strings.Split(ruleset, "\n") {
		if m := tableLine.FindStringSubmatch(ln); m != nil {
			cur = m[1] + " " + m[2]
			continue
		}
		if cur != "" && dropHook.MatchString(ln) {
			out[cur] = true
		}
	}
	return out
}

type beforeUnit struct{ active, enabled string }

func readBeforeUnits(c *cli.Ctx) map[string]beforeUnit {
	b, err := os.ReadFile(c.RP(BeforeDir + "/" + beforeUnits))
	if err != nil {
		return nil
	}
	out := map[string]beforeUnit{}
	for _, ln := range strings.Split(string(b), "\n") {
		if f := strings.Fields(ln); len(f) == 3 {
			out[f[0]] = beforeUnit{f[1], f[2]}
		}
	}
	return out
}

// sshMissing verifies ssh against what saveBefore recorded: sshd (or its socket) active as it was, something listening on tcp 22, and no table with an
// input hook and policy drop that was not there before. It returns what is wrong, and the commands that repair it. Without a record there is nothing to
// compare with and nothing is reported.
func sshMissing(c *cli.Ctx) (miss, repair []string) {
	units := readBeforeUnits(c)
	if units == nil {
		return nil, nil
	}
	sshBefore := false
	for _, u := range []string{"sshd.service", "sshd.socket"} {
		if units[u].active == "active" {
			sshBefore = true
			if unit(c, "is-active", u) != "active" {
				miss = append(miss, u+" is not active (it was before the takeover)")
				repair = append(repair, "systemctl start "+u)
			}
		}
	}
	if sshBefore && strings.TrimSpace(c.ExecRaw(10*time.Second, applyCmd("ss", "-H", "-ltn", "sport = :22")).Stdout) == "" {
		miss = append(miss, "nothing listens on tcp port 22 (something did before the takeover)")
	}
	before, _ := os.ReadFile(c.RP(BeforeDir + "/" + beforeRuleset))
	was := dropTables(string(before))
	var now []string
	for t := range dropTables(c.ExecRaw(15*time.Second, applyCmd("nft", "list", "ruleset")).Stdout) {
		if !was[t] {
			now = append(now, t)
		}
	}
	sort.Strings(now)
	for _, t := range now {
		miss = append(miss, "table "+t+" has an input hook with policy drop and was not there before the takeover (it would block ssh)")
		repair = append(repair, "nft delete table "+t)
	}
	return miss, repair
}

// repairSSH runs the repair commands sshMissing named.
func repairSSH(c *cli.Ctx, repair []string) {
	for _, r := range repair {
		c.ExecRaw(30*time.Second, applyCmd(strings.Fields(r)...))
	}
}
