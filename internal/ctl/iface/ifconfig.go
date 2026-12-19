// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"text/tabwriter"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
)

func init() { cli.Register(IfconfigSpec()) }

// IfconfigSpec is `dmzctl ifconfig` (Q-WEB-13 2A, R-CLI-116): the NICs in one table, and the commands that adopt a specific NIC into a role and take it
// over. It is a front end to the node's configuration: the network files stay dmzd's to write.
func IfconfigSpec() *cli.Spec {
	adopt := func(name, help string) *cli.Spec {
		return &cli.Spec{Name: name, Root: cli.RootYes, Help: help,
			Flags: cli.EditFlags(),
			Args:  []*cli.Arg{{Name: "nic", N: cli.One, Help: "the device, as this box names it now (ens18)"}, {Name: "role", N: cli.One, Help: "wan, lan, a zone's name, or ha"}},
			Run:   func(c *cli.Ctx, a *cli.Args) int { c.AskKeep = true; return assign(c, a, true) }}
	}
	return &cli.Spec{
		Name: "ifconfig", Root: cli.RootConfig, Help: "the box's network devices in one table; adopt or take over a specific one",
		Desc: "dmzctl ifconfig: network devices by name. node.yml binds a device by its MAC; you never type one.\n\n" +
			"  dmzctl ifconfig                       every device: link, speed, driver, MAC, the role it holds and the name it gets\n" +
			"  dmzctl ifconfig adopt ens18 lan       the device ens18 now holds the lan role (its MAC is written to node.yml, then applied)\n" +
			"  dmzctl ifconfig rename ens18 lan      the same as adopt\n" +
			"  dmzctl ifconfig takeover ens18        give the adopted device its role's name now, so dmzd's configuration applies to it\n" +
			"  dmzctl ifconfig set ens21 10.20.0.1/24   addresses on a device that holds no role (closed by the firewall until a rule names it)\n" +
			"  dmzctl ifconfig unset ens21           remove them again\n\n" +
			"A role is wan, lan (a zone's name when there are several) or ha. On a box dmzd does not manage yet, takeover hands every\n" +
			"device to dmzd at once (dmzctl host takeover --rename-links, under the dead-man timer). Run takeover from the console: each link drops briefly.\n",
		Run: runShow,
		Subs: append([]*cli.Spec{
			{Name: "show", Root: cli.RootConfig, Help: "every device with its link, speed, driver, MAC and role (the default)", Run: runShow},
			adopt("adopt", "the device takes the role (its MAC is written to node.yml)"),
			adopt("rename", "the same as adopt"),
			{Name: "takeover", Root: cli.RootYes, Help: "give adopted devices their role's name now (on a box not yet managed: the whole takeover)",
				Flags: []*cli.Flag{{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "show the plan and change nothing"},
					{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"}},
				Args: []*cli.Arg{{Name: "nic", N: cli.Plus, Help: "the devices, as this box names them now"}},
				Run:  runIfTakeover},
			tuneSpec(),
			featuresSpec(),
		}, setSpecs()...),
	}
}

// device is one row of the table: what /sys/class/net says of a NIC.
type device struct {
	nic
	carrier       string // "1", "0" or "" (unreadable: the link is administratively down)
	speed, driver string
}

func readDevice(c *cli.Ctx, n nic) device {
	base := c.RP("/sys/class/net/" + n.name)
	rd := func(f string) string {
		b, _ := os.ReadFile(filepath.Join(base, f))
		return strings.TrimSpace(string(b))
	}
	d := device{nic: n, carrier: rd("carrier"), speed: "-", driver: "-"}
	if v, err := strconv.Atoi(rd("speed")); err == nil && v > 0 {
		if v%1000 == 0 {
			d.speed = strconv.Itoa(v/1000) + "G"
		} else {
			d.speed = strconv.Itoa(v) + "M"
		}
	}
	if t, err := os.Readlink(filepath.Join(base, "device", "driver")); err == nil {
		d.driver = filepath.Base(t)
	}
	return d
}

func (d device) link() string {
	switch {
	case d.carrier == "1":
		return "up"
	case d.carrier == "0":
		return "no link"
	case d.state != "":
		return strings.ToLower(d.state)
	}
	return "-"
}

// placeholder is the device name a role's match names without a MAC (a document made on a workstation, Q-WEB-13 1A).
func (r role) placeholder() string {
	m := ctlnet.MapAt(r.holder, "match")
	if m == nil || r.mac() != "" {
		return ""
	}
	v, _ := m.Get("name")
	return ctlnet.Str(v)
}

// R-CLI-116: one table with a header, a row per device, then a row per role whose device is missing.
func runShow(c *cli.Ctx, a *cli.Args) int {
	roles := loadRoles(c, a)
	tw := tabwriter.NewWriter(c.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "DEVICE\tLINK\tSPEED\tDRIVER\tMAC\tROLE\tNAME")
	seen, pending := map[string]bool{}, false
	for _, n := range systemNICs(c) {
		d := readDevice(c, n)
		seen[n.mac] = true
		roleCol, nameCol := "free", "-"
		for _, r := range roles {
			switch {
			case r.mac() == n.mac:
				roleCol, nameCol = r.label, orDash(r.name)
			case r.placeholder() == n.name:
				roleCol, nameCol = r.label+" (by name: adopt to bind)", orDash(r.name)
			default:
				continue
			}
			if r.name != "" && r.name != n.name {
				nameCol += " (at takeover)"
				pending = true
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n", n.name, d.link(), d.speed, d.driver, n.mac, roleCol, nameCol)
	}
	var missing []string
	for _, r := range roles {
		if m := r.mac(); m != "" && !seen[m] {
			fmt.Fprintf(tw, "-\tMISSING\t-\t-\t%s\t%s\t%s\n", m, r.label, orDash(r.name))
			missing = append(missing, r.label)
		} else if p := r.placeholder(); p != "" && !hasNIC(c, p) {
			fmt.Fprintf(tw, "%s\tMISSING\t-\t-\t-\t%s (by name)\t%s\n", p, r.label, orDash(r.name))
			missing = append(missing, r.label)
		}
	}
	_ = tw.Flush()
	if pending {
		c.Println("\n(at takeover): the device gets that name from `dmzctl ifconfig takeover DEVICE` or the next takeover.")
	}
	for _, m := range missing {
		c.Printf("%s: no device of this box matches; dmzctl ifconfig adopt <DEVICE> %s\n", m, m)
	}
	return 0
}

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func hasNIC(c *cli.Ctx, name string) bool {
	for _, n := range systemNICs(c) {
		if n.name == name {
			return true
		}
	}
	return false
}

// managedFn says whether dmzd already manages this box's interfaces, and whether a takeover waits for its confirm (host.Managed); tests replace it.
var managedFn = host.Managed

// R-CLI-116: `ifconfig takeover DEVICE...`. Each device must hold a role by MAC (adopt first). On a managed box the devices get their roles' names
// now, through the rename of R-CLI-113 (the ssh guard, the undo lines, the confirm); on a box not yet managed it is the whole takeover.
func runIfTakeover(c *cli.Ctx, a *cli.Args) int {
	roles := loadRoles(c, a)
	nics := systemNICs(c)
	var labels []string
	for _, want := range a.List("nic") {
		var dev *nic
		for i := range nics {
			if nics[i].name == want {
				dev = &nics[i]
			}
		}
		if dev == nil {
			// a device already renamed to its role's name is named by that name now
			return c.Failf("%s: no such device on this box (dmzctl ifconfig shows them)", want)
		}
		var holder *role
		for i := range roles {
			if roles[i].mac() == dev.mac {
				holder = &roles[i]
			}
		}
		if holder == nil {
			for _, r := range roles {
				if r.placeholder() == want {
					return c.Failf("%s is named by the %s role but not bound yet: dmzctl ifconfig adopt %s %s", want, r.label, want, r.label)
				}
			}
			return c.Failf("%s holds no role: dmzctl ifconfig adopt %s ROLE first", want, want)
		}
		labels = append(labels, holder.label)
	}
	managed, pending := managedFn(c)
	if pending {
		return c.Failf("a takeover is waiting for its confirm: dmzctl host confirm (or wait for the rollback), then run this again")
	}
	if !managed {
		c.Printf("dmzd does not manage this box's interfaces yet: the takeover hands every device to dmzd at once (%s included).\n", strings.Join(a.List("nic"), ", "))
		argv := []string{"host", "takeover", "--rename-links"}
		if a.Bool("dry-run") {
			c.Println("--dry-run: would run dmzctl " + strings.Join(argv, " "))
			return 0
		}
		return cli.Execute(c, cli.Root(c.Prog), argv)
	}
	return renameRoles(c, a, roles, labels, a.Bool("dry-run"), a.Bool("yes"))
}
