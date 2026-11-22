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
	beforeRuleset = "nft-ruleset.txt"
	beforeDropins = "nftables-dropins.txt"
	beforeConf    = "nftables.conf"
	beforeNoConf  = "nftables.conf.absent"
)

// beforeUnitList are the units whose state is recorded: the firewall loaders and ssh.
var beforeUnitList = []string{"nftables.service", "sshd.service", "sshd.socket", "iptables.service", "ip6tables.service", "firewalld.service", "ufw.service"}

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
	var units strings.Builder
	for _, u := range beforeUnitList {
		act, en := unit(c, "is-active", u), unit(c, "is-enabled", u)
		fmt.Fprintf(&units, "%s %s %s\n", u, dash(act), dash(en))
	}
	if err := put(beforeUnits, units.String()); err != nil {
		return err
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
