// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"bufio"
	"fmt"
	"net/netip"
	"os"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// `dmzctl ha plan [LOGIN@HOST]` (R-CLI-81, Q-HA-33 part 1): the planning document of adding a second node, written without changing anything. Without a
// host it needs only this box's gateway.yml; with one it adds the second box's read-only facts (host key confirmed, no sudo, nothing installed).

func planSpec() *cli.Spec {
	return &cli.Spec{
		Name: "plan", Root: cli.RootConfig, Help: "write the plan of making this box a pair: addresses of both nodes, VIPs, what changes, what to do elsewhere (changes nothing)",
		Desc: "dmzctl ha plan [LOGIN@HOST]: the planning document of `dmzctl ha add`, from this box's gateway.yml alone, or with the second box's facts " +
			"read over ssh (read only: no sudo, no install). Written to --out, else " + StateDir + "/plan-<time>.md (as root), and printed.",
		Args: []*cli.Arg{{Name: "target", N: cli.Optional}},
		Flags: []*cli.Flag{
			{Names: []string{"--ha-nic"}, Dest: "ha-nic", Kind: cli.String, Metavar: "MAC", Help: "this node's NIC for the HA cable (default: the only NIC the config does not use)"},
			{Names: []string{"--wan-dhcp"}, Dest: "wan-dhcp", Kind: cli.Bool, Help: "plan the WAN switched to DHCP (the shared WAN needs a lease)"},
			{Names: []string{"--witness"}, Dest: "witness", Kind: cli.String, Metavar: "IP", Help: "a LAN host both nodes can ping"},
			{Names: []string{"--takeback-delay"}, Dest: "takeback-delay", Kind: cli.Int, Help: "seconds before the primary takes the WAN back"},
			{Names: []string{"--secondary-hostname"}, Dest: "secondary-hostname", Kind: cli.String, Help: "default: this node's name with -b"},
			{Names: []string{"--window"}, Dest: "window", Kind: cli.Int, Default: "20", Help: "the rollback window the plan describes (minutes)"},
			{Names: []string{"--out"}, Dest: "out", Kind: cli.String, Metavar: "FILE", Help: "write the plan here"},
			{Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Hidden: true},
		},
		Run: runPlan,
	}
}

func init() { ha.AddSub(planSpec()) }

func runPlan(c *cli.Ctx, a *cli.Args) int {
	x := &adder{c: c, a: a, in: bufio.NewReader(c.Stdin), window: a.Int("window")}
	doc, err := x.plan()
	if err != nil {
		return c.Fail(err)
	}
	out := a.Str("out")
	if out == "" && isRoot() {
		if err := os.MkdirAll(c.RP(StateDir), 0o700); err == nil {
			out = c.RP(StateDir + "/plan-" + c.Now().Format("20060102-150405") + ".md")
		}
	}
	fmt.Fprint(c.Stdout, doc)
	if out != "" {
		if err := os.WriteFile(out, []byte(doc), 0o600); err != nil {
			return c.Failf("cannot write the plan: %v", err)
		}
		c.Printf("\nplan written to %s (nothing else was changed)\n", out)
	}
	return 0
}

// plan builds the document. A conversion that is refused today is not an error of the plan: it is its first section.
func (x *adder) plan() (string, error) {
	c := x.c
	x.path = c.ConfigPath(x.a)
	cfg, err := cli.LoadConfig(x.path)
	if err != nil {
		return "", err
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return "", fmt.Errorf("%s does not validate: %v", x.path, err)
	}
	if m.Ha != nil {
		return "", fmt.Errorf("this box is already part of a pair (ha: in %s)", x.path)
	}
	x.cfg, x.m = cfg, m
	var b strings.Builder
	w := func(f string, v ...any) { fmt.Fprintf(&b, f+"\n", v...) }
	w("# Plan: %s becomes the primary of a shared-WAN pair", m.Hostname)
	w("")
	w("Written by `dmzctl ha plan` on %s from %s. Nothing was changed by writing it. The change itself is `dmzctl ha add LOGIN@HOST`"+
		" (docs/install/HA-ADD.md).", c.Now().Format("2006-01-02 15:04 MST"), x.path)
	w("")

	nics, nerr := localNICs(c)
	x.local = map[string]NIC{}
	var blockers []string
	if nerr != nil {
		blockers = append(blockers, nerr.Error())
	} else {
		for _, n := range nics {
			switch n.Name {
			case m.Wan.Name:
				x.local[RoleWAN] = n
			case firstLanName(m):
				x.local[RoleLAN] = n
			}
		}
		if hn, err := pickHANIC(c, m, nics, x.a.Str("ha-nic")); err != nil {
			blockers = append(blockers, err.Error())
		} else {
			x.local[RoleHA] = hn
		}
	}
	// the second box's MACs are matched at `ha add` time; its addresses do not depend on them, so the plan converts with dummy local ones
	o := x.opts(Match{}, Facts{})
	o.SecWANMAC, o.SecLANMAC, o.SecHAMAC = "02:00:00:00:00:01", "02:00:00:00:00:02", "02:00:00:00:00:03"
	conv, cerr := ha.Convert(cfg, o)
	if cerr != nil {
		blockers = append(blockers, cerr.Error())
	}
	w("## 1. Blockers")
	w("")
	if len(blockers) == 0 {
		w("None: the conversion is possible as planned.")
	}
	for _, bl := range blockers {
		w("- **%s**", bl)
	}
	w("")
	if cerr != nil {
		w("The rest of the plan needs the conversion; fix the blockers above and run `dmzctl ha plan` again.")
		return b.String(), nil
	}
	pm, err := model.Resolve(conv.Primary)
	if err != nil {
		return "", err
	}
	sm, err := model.Resolve(conv.Secondary)
	if err != nil {
		return "", err
	}
	x.conv, x.pm, x.sm = conv, pm, sm

	w("## 2. Addresses")
	w("")
	w("| | this box (primary) | second box (secondary) | shared (VIP, held by the active node) |")
	w("|---|---|---|---|")
	w("| hostname | %s | %s | |", pm.Hostname, sm.Hostname)
	for i, l := range pm.Lans {
		var sAddr string
		if i < len(sm.Lans) && sm.Lans[i].Addr != nil {
			sAddr = sm.Lans[i].Addr.String()
		}
		vip := ""
		if i == 0 {
			vip = fmt.Sprintf("%s/%d", pm.Ha.VipLan.Addr, pm.Ha.VipLan.Net.Bits())
		} else if vz := pm.Ha.VipZones[l.Zone]; len(vz) > 0 {
			var vs []string
			for _, v := range vz {
				vs = append(vs, fmt.Sprintf("%s/%d", v.Addr, v.Net.Bits()))
			}
			vip = strings.Join(vs, ", ")
		}
		own := ""
		if l.Addr != nil {
			own = l.Addr.String()
		}
		w("| LAN %s (%s) | %s | %s | %s (the clients' gateway and DNS, as today) |", l.Zone, l.Name, own, sAddr, vip)
	}
	w("| WAN | | | one DHCP lease on `%s`, held by the active node (the physical NIC becomes `%s`) |", pm.Wan.Name, underlay(pm))
	w("| HA link | %s on `%s` | %s | |", ifaceStr(pm.Ha.Link.Addr), pm.Ha.Link.Name, peerStr(pm.Ha.Peer, pm.Ha.Link.Addr))
	w("")
	w("This box's HA NIC is %s; the second box's three NICs are matched by the wire at `ha add` time (a marked frame per role).", nicStr(x.local[RoleHA]))
	w("")

	w("## 3. What changes on this box")
	w("")
	w("- The NICs are renamed: the WAN NIC `%s` becomes `%s` with `%s` on top; the HA NIC %s becomes `%s`. Each link drops for a few seconds.",
		x.local[RoleWAN].Name, underlay(pm), pm.Wan.Name, nicStr(x.local[RoleHA]), pm.Ha.Link.Name)
	w("- The LAN address the clients use stays, but keepalived holds it (the VIP); this box gets its own address next to it. The LAN drops for a few seconds.")
	w("- New services: keepalived (the VIPs), dmz-ha-guard (who is active, the WAN lease), conntrackd (connection state), Kea's hot-standby (leases).")
	w("- New secrets (made at `ha add`, never shown): the VRRP secret and the sync key in /etc/dmz/ha.")
	w("- The configuration change (this box's gateway.yml, standalone to primary):")
	w("")
	// both sides in the dumper's form, so only real changes show (not the file's own formatting or comments)
	before, err1 := dumpYAML(cfg)
	after, err2 := dumpYAML(conv.Primary)
	if err1 != nil || err2 != nil {
		return "", fmt.Errorf("cannot write the configuration as YAML: %v %v", err1, err2)
	}
	w("```diff")
	b.WriteString(cli.UnifiedDiff(before, after, "standalone", "primary", 2))
	w("```")
	w("")

	w("## 4. What to do elsewhere")
	w("")
	todo := todoLines(m, pm, sm)
	if len(todo) == 0 {
		w("Nothing found: no DHCP relays and no routing peers to tell about the second node.")
	}
	for _, t := range todo {
		w("- %s", t)
	}
	for _, n := range conv.Notes {
		w("- note: %s", n)
	}
	w("")

	w("## 5. The change, and the way back")
	w("")
	w("`sudo dmzctl ha add LOGIN@HOST`, from the console or tmux. Before its last question nothing on this box changes (dmzd may be installed on the second box). After it:")
	w("")
	w("1. this box: secrets, a restore point, a timer that puts the standalone config back after %d minutes unless the run finishes, then its pair config (renamed NICs; active within 90 s);", x.window+10)
	w("2. the second box: its config and the secrets, its takeover with a %d minute window;", x.window)
	w("3. both: the pairing (codes compared for you), a second apply, this box MASTER and the second box held (in maintenance);")
	w("4. this box's timer is cancelled, then the second box confirms and is released to stand by (BACKUP).")
	w("")
	w("The second box is held in maintenance until its confirm, so it never takes the LAN address or the WAN before then (Q-HA-37). "+
		"If a step fails, the second box is stopped and rolled back first, then this box goes back to its standalone config. "+
		"If the run is killed, the timers undo both. The standalone config is kept in %s.", StandaloneFile)
	w("")
	w("The command journal (`dmzctl journal`) is switched on on both boxes and stays on; `ha add --no-journal` leaves it as it is (Q-HA-36).")
	w("")

	if t := x.a.Str("target"); t != "" {
		if err := x.planRemote(&b, t); err != nil {
			w("## 6. The second box")
			w("")
			w("Could not be read: %v", err)
		}
	} else {
		w("## 6. The second box")
		w("")
		w("Not read. `dmzctl ha plan LOGIN@HOST` adds its facts and checks (read only).")
	}
	return b.String(), nil
}

// planRemote is section 6 with a host: the read-only facts and checks of R-CLI-76, nothing else.
func (x *adder) planRemote(b *strings.Builder, target string) error {
	login, host, err := parseTarget(target, x.c.Env("SUDO_USER"))
	if err != nil {
		return err
	}
	x.host = host
	r, err := newSession(x, login, host)
	if err != nil {
		return err
	}
	x.r = r
	defer r.Close()
	out, err := x.remote(30*time.Second, readScript, nil, false)
	if err != nil {
		return err
	}
	if x.facts, err = parseFacts(out); err != nil {
		return err
	}
	x.planFacts(b, host)
	return nil
}

// planFacts writes section 6 from the facts read.
func (x *adder) planFacts(b *strings.Builder, host string) {
	w := func(f string, v ...any) { fmt.Fprintf(b, f+"\n", v...) }
	w("## 6. The second box (%s, read %s)", host, x.c.Now().Format("15:04"))
	w("")
	if same := sameBox(x.facts, x.local); same != "" {
		w("- **FAIL** %s is this box itself (it has this box's NIC %s)", host, same)
		return
	}
	for _, l := range preChecks(x.facts, localArch(), x.c.Now().Unix(), false) {
		w("- %s %s", l.Level, l.Text)
	}
	if len(x.facts.existing()) > 0 {
		w("- `ha add --force` will be needed: it copies %s to /var/lib/dmz/backup there and replaces them (R-CLI-112)", strings.Join(x.facts.existing(), ", "))
	}
	if x.facts.Dmzd != "" {
		w("- dmzd %s is installed there", x.facts.Dmzd)
	} else {
		w("- dmzd is not installed there: `ha add` asks to install this box's version")
	}
	w("")
	w("| NIC | MAC | link | MTU | IPv4 |")
	w("|---|---|---|---|---|")
	ns := x.facts.Ethers()
	sort.Slice(ns, func(i, j int) bool { return ns[i].Name < ns[j].Name })
	for _, n := range ns {
		link := "no carrier"
		if n.Carrier() {
			link = "up"
		}
		w("| %s | %s | %s | %d | %s |", n.Name, n.MAC, link, n.MTU, strings.Join(n.Addrs, ", "))
	}
	w("")
	w("Which NIC is which is decided by the wire at `ha add` time; a NIC without carrier there will not match.")
}

func firstLanName(m *model.Model) string {
	if len(m.Lans) == 0 {
		return ""
	}
	return m.Lans[0].Name
}

func underlay(pm *model.Model) string {
	if pm.Ha != nil && pm.Ha.Shared != nil && pm.Ha.Shared.Underlay != "" {
		return pm.Ha.Shared.Underlay
	}
	return pm.Wan.Name + "p"
}

func ifaceStr(i *model.Iface) string {
	if i == nil {
		return ""
	}
	return fmt.Sprintf("%s/%d", i.Addr, i.Net.Bits())
}

func peerStr(p netip.Addr, own *model.Iface) string {
	if !p.IsValid() {
		return ""
	}
	if own != nil {
		return fmt.Sprintf("%s/%d", p, own.Net.Bits())
	}
	return p.String()
}

func nicStr(n NIC) string {
	if n.Name == "" {
		return "(none chosen)"
	}
	return fmt.Sprintf("`%s` (%s)", n.Name, n.MAC)
}

// dumpYAML is the document in the form `ha convert` writes it.
func dumpYAML(m *config.Map) (s string, err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("%v", p)
		}
	}()
	return pyyaml.Dump(cli.ToYAML(m)), nil
}
