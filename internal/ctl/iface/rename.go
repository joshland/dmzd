// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"bufio"
	"encoding/json"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// renameStep is one NIC whose kernel name differs from the name its role is configured with.
type renameStep struct{ role, from, to, mac string }

// sshNIC names the interface that carries the admin's ssh session: the one holding the local address of $SSH_CONNECTION. "" is the console (no session).
func sshNIC(c *cli.Ctx) (string, error) {
	f := strings.Fields(c.Env("SSH_CONNECTION"))
	if len(f) != 4 {
		return "", nil
	}
	r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "-j", "addr", "show"}})
	if r.Err != nil {
		return "", r.Err
	}
	var links []struct {
		Ifname   string `json:"ifname"`
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &links); err != nil {
		return "", err
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Local == f[2] {
				return l.Ifname, nil
			}
		}
	}
	return "", nil
}

// R-CLI-113: `iface rename [ROLE]` gives each role's NIC the configured name now, at runtime, without an apply and without the HA secrets.
func runRename(c *cli.Ctx, a *cli.Args) int {
	var only []string
	if r := a.Str("role"); r != "" {
		only = []string{r}
	}
	return renameRoles(c, a, loadRoles(c, a), only, a.Bool("dry-run"), a.Bool("yes"))
}

// renameRoles renames the NICs of the roles named in only (every role when only is empty) to their configured names: `iface rename` and
// `ifconfig takeover` on a managed box (R-CLI-113, R-CLI-116).
func renameRoles(c *cli.Ctx, a *cli.Args, roles []role, only []string, dryRun, yes bool) int {
	nics := systemNICs(c)
	var steps []renameStep
	want := map[string]bool{}
	for _, o := range only {
		want[o] = true
	}
	found := map[string]bool{}
	for _, r := range roles {
		if len(only) > 0 && !want[r.label] {
			continue
		}
		found[r.label] = true
		if r.name == "" || r.mac() == "" {
			continue
		}
		var cur *nic
		for i := range nics {
			if nics[i].mac == r.mac() {
				cur = &nics[i]
			}
		}
		if cur == nil {
			return c.Failf("%s: no NIC of this box has the MAC of the %s role (dmzctl iface list shows the NICs; dmzctl iface assign %s <NIC> moves the role)", r.name, r.label, r.label)
		}
		if cur.name == r.name {
			continue
		}
		for _, n := range nics {
			if n.name == r.name {
				return c.Failf("cannot rename %s to %s for the %s role: another NIC (MAC %s) already has that name. Rename or reassign that one first (dmzctl iface list)", cur.name, r.name, r.label, n.mac)
			}
		}
		steps = append(steps, renameStep{r.label, cur.name, r.name, cur.mac})
	}
	for _, o := range only {
		if !found[o] {
			var labels []string
			for _, r := range roles {
				labels = append(labels, r.label)
			}
			return c.Failf("no role %q in the configuration (roles with a NIC: %s)", o, orNone(labels))
		}
	}
	if len(steps) == 0 {
		c.Println("nothing to rename")
		return 0
	}
	for _, s := range steps {
		c.Printf("%s -> %s  (%s, MAC %s)\n", s.from, s.to, s.role, s.mac)
	}
	ssh, err := sshNIC(c)
	if err != nil {
		return c.Failf("cannot tell which interface carries your ssh session (%v): run this from the console", err)
	}
	for _, s := range steps {
		if ssh != "" && s.from == ssh {
			return c.Failf("%s carries your ssh session: renaming it takes the link down and the session with it. Run `dmzctl iface rename %s` from the console", ssh, s.role)
		}
	}
	for _, s := range steps {
		c.Printf("undo: ip link set %s name %s\n", s.to, s.from)
	}
	c.Println("Runtime only: the .link files are written by the next apply, and the name holds until then. Each link drops briefly.")
	if dryRun {
		c.Println("--dry-run: nothing changed")
		return 0
	}
	if !yes {
		c.Printf("Rename now? [y/N] ")
		line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
		if l := strings.ToLower(strings.TrimSpace(line)); l != "y" && l != "yes" {
			c.Println("not renamed")
			return 1
		}
	}
	for _, s := range steps {
		for i, argv := range [][]string{{"ip", "link", "set", "dev", s.from, "down"}, {"ip", "link", "set", "dev", s.from, "name", s.to}, {"ip", "link", "set", "dev", s.to, "up"}} {
			if r := c.ExecRaw(10*time.Second, apply.Cmd{Argv: argv}); r.Err != nil {
				if i == 1 {
					// The link is down under its old name: bring it back up rather than leave the box with a dead link.
					c.ExecRaw(10*time.Second, apply.Cmd{Argv: []string{"ip", "link", "set", "dev", s.from, "up"}})
					return c.Failf("%s: %v (the link is back up as %s; nothing renamed)", strings.Join(argv, " "), r.Err, s.from)
				}
				return c.Failf("%s: %v (undo: ip link set %s name %s)", strings.Join(argv, " "), r.Err, s.to, s.from)
			}
		}
		c.Printf("renamed %s to %s\n", s.from, s.to)
	}
	return 0
}
