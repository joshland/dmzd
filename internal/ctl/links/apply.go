// SPDX-License-Identifier: GPL-2.0-only

package links

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// roleKeys are node.yml's keys that put an address or a role on a link; without any of them node.yml is links only (R-CLI-120).
var roleKeys = []string{"wan", "lan", "ha", "interfaces", "uplinks"}

// render is R-CLI-121: the networkd files node.yml asks for, by file name, from dmzd's own renderer. Links only: validate.LinksOnly and the link part of
// the renderer. With a role: the whole document (node.yml merged with dmzd.yml when that is there) is checked by validate.Validate, and the files are
// every file the full render puts under /etc/systemd/network, the ones an apply would write.
func (e *env) render(node *config.Map) (map[string]string, error) {
	b, err := os.ReadFile(e.mainPath())
	if err != nil {
		b = nil
	}
	return e.renderWith(node, b)
}

// renderWith renders node.yml beside the given dmzd.yml text (nil: none), for a change to both files checked before either is written.
func (e *env) renderWith(node *config.Map, main []byte) (map[string]string, error) {
	roles := false
	for _, k := range roleKeys {
		roles = roles || get(node, k) != nil
	}
	if !roles {
		if errs := validate.LinksOnly(node); len(errs) > 0 {
			return nil, problems("node.yml", errs)
		}
		return render.LinkFiles(model.ResolveLinksOnly(node)), nil
	}
	var doc any = node
	if b := main; b != nil {
		nb, err := cli.Dump(node)
		if err != nil {
			return nil, err
		}
		merged, err := config.Merge([]byte(nb), b)
		if err != nil {
			return nil, cli.Errorf("%s and %s: %v", e.nodePath(), e.mainPath(), err)
		}
		if doc, err = config.Parse(merged); err != nil {
			return nil, cli.Errorf("%s and %s: %v", e.nodePath(), e.mainPath(), err)
		}
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		return nil, cli.Errorf("%v%s", problems("the configuration", errs), rangeHint(doc, errs))
	}
	m, err := model.Resolve(doc)
	if err != nil {
		return nil, cli.Errorf("the configuration: %v", err)
	}
	out := map[string]string{}
	for _, f := range render.Render(m).Files {
		if strings.HasPrefix(f.Path, render.NetworkDir+"/") {
			out[strings.TrimPrefix(f.Path, render.NetworkDir+"/")] = f.Content
		}
	}
	return out, nil
}

// rangeHint explains a LAN address inside the DHCP range (field, 2026-12-31: the second node of a pair took the first's dmzd.yml, whose
// range held its LAN address): the range is the pair's (dmzd.yml), the address this node's, and the command that fixes it with the first free
// address of the subnet outside the range, not the VIP and not the address now. Empty for every other problem.
func rangeHint(doc any, errs []string) string {
	hit := false
	for _, e := range errs {
		hit = hit || strings.HasPrefix(e, "lan.dhcp.range: contains lan.address")
	}
	m, _ := doc.(*config.Map)
	lan, _ := get(m, "lan").(*config.Map)
	dhcp, _ := get(lan, "dhcp").(*config.Map)
	if !hit || lan == nil || dhcp == nil {
		return ""
	}
	p, err := netip.ParsePrefix(str(get(lan, "address")))
	lohi := strings.SplitN(str(get(dhcp, "range")), "-", 2)
	if err != nil || len(lohi) != 2 {
		return ""
	}
	lo, err1 := netip.ParseAddr(strings.TrimSpace(lohi[0]))
	hi, err2 := netip.ParseAddr(strings.TrimSpace(lohi[1]))
	if err1 != nil || err2 != nil {
		return ""
	}
	var vip netip.Addr
	ha, _ := get(m, "ha").(*config.Map)
	if v, _ := get(ha, "vip").(*config.Map); v != nil {
		if vp, err := netip.ParsePrefix(str(get(v, "lan"))); err == nil {
			vip = vp.Addr()
		}
	}
	link := str(get(lan, "link"))
	if link == "" {
		link = "lan0"
	}
	free := ""
	for a := p.Masked().Addr().Next(); p.Contains(a) && p.Contains(a.Next()); a = a.Next() { // the last address is the broadcast
		if (a.Compare(lo) < 0 || a.Compare(hi) > 0) && a != vip && a != p.Addr() {
			free = fmt.Sprintf("%s/%d", a, p.Bits())
			break
		}
	}
	h := fmt.Sprintf("\nThis node's LAN address %s is inside the DHCP range %s - %s. The range is the pair's (dmzd.yml, zones), the address is this node's (node.yml):", p.Addr(), lo, hi)
	if free != "" {
		h += fmt.Sprintf(" give this node an address outside the range and not the other node's, for example\n  dmzctl links role %s lan --address %s --no-apply", link, free)
	}
	return h + "\nor move the range in dmzd.yml (then on both nodes)."
}

func problems(what string, errs []string) error {
	return cli.Errorf("%s has %d problem(s), nothing written:\n  - %s", what, len(errs), strings.Join(errs, "\n  - "))
}

// managers are the units that configure links beside networkd (R-CLI-122): NetworkManager, netctl, and the network rows of the takeover's table
// (host.Competitors: Debian's ifupdown, connman, wicd, dhcpcd, iwd, wpa_supplicant). keepRunning: disabled, never stopped (ifupdown's stop runs ifdown -a).
type manager struct {
	unit        string
	keepRunning bool
}

func managers() []manager {
	out := []manager{{"NetworkManager.service", false}, {"NetworkManager-wait-online.service", false}, {"netctl.service", false}}
	for _, t := range host.Competitors {
		if t.Feature == "network" {
			out = append(out, manager{t.Unit, t.KeepRunning})
		}
	}
	return out
}

func (e *env) systemctl(args ...string) cli.Result {
	argv := []string{"systemctl"}
	if !e.live {
		argv = append(argv, "--root="+e.sysRoot)
	}
	return e.c.ExecRaw(20*time.Second, apply.Cmd{Argv: append(argv, args...)})
}

// unitState is (installed, enabled, active). Off the running system nothing is active.
func (e *env) unitState(u string) (bool, bool, bool) {
	r := e.systemctl("is-enabled", u)
	st := strings.TrimSpace(r.Stdout)
	if st == "" || strings.Contains(r.Stderr, "No such file") || strings.Contains(r.Stderr, "not found") || st == "not-found" {
		return false, false, false
	}
	en := st == "enabled" || st == "enabled-runtime" || st == "alias" || st == "static" && strings.HasPrefix(u, "ifup@")
	active := false
	if e.live {
		active = strings.TrimSpace(e.systemctl("is-active", u).Stdout) == "active"
	}
	return st != "masked", en, active
}

// apply is R-CLI-121 and R-CLI-122.
func (e *env) apply(a *cli.Args) int {
	c := e.c
	dry, atBoot := a.Bool("dry-run"), a.Bool("at-boot") || !e.live
	if msg := e.legacy(); msg != "" {
		return c.Failf("%s", msg)
	}
	node, err := e.loadNode(false)
	if err != nil {
		return c.Fail(err)
	}
	if miss := e.missing(node); miss != nil {
		return c.Failf("%s", missingText(miss))
	}
	files, err := e.render(node)
	if err != nil {
		return c.Fail(err)
	}
	// R-CLI-122: the other network managers, found before anything is written. A running one refuses a live apply: its files and dmzd's would both hold
	// the links, and stopping it here (no dead-man timer) could cut the session. --at-boot disables it and leaves it running until the reboot.
	type found struct {
		m               manager
		enabled, active bool
	}
	var fs []found
	var running []string
	for _, m := range managers() {
		inst, en, act := e.unitState(m.unit)
		if !inst || (!en && !act) {
			continue
		}
		fs = append(fs, found{m, en, act})
		if act {
			running = append(running, m.unit)
		}
	}
	netplan, _ := filepath.Glob(e.p("/etc/netplan/*.y*ml"))
	if e.live && !atBoot && (len(running) > 0 || len(netplan) > 0) {
		what := strings.Join(running, ", ")
		if len(netplan) > 0 {
			what = strings.TrimPrefix(what+", netplan ("+strings.Join(baseNames(netplan), ", ")+")", ", ")
		}
		return c.Failf("another network manager holds this box's links: %s. dmzd's networkd files and its cannot both run. Either:\n"+
			"  dmzctl links apply --at-boot   write dmzd's files and disable it now; the box comes up on dmzd's files at the next boot (reboot from the console)\n"+
			"  dmzctl host takeover           now, under the dead-man timer (it needs the whole configuration: node.yml and dmzd.yml)", what)
	}
	dir := e.p(render.NetworkDir)
	changed := e.writeFiles(dir, files, dry)
	e.moveForeign(dir, dry)
	for _, f := range fs {
		verb := "disable"
		say := "disabled " + f.m.unit
		if f.active {
			say += " (still running until the reboot)"
		}
		if dry {
			c.Printf("would %s %s\n", verb, f.m.unit)
			continue
		}
		if r := e.systemctl("disable", f.m.unit); r.Err != nil {
			return c.Failf("systemctl disable %s: %v", f.m.unit, r.Err)
		}
		c.Println(say)
		if f.m.unit == "networking.service" { // udev starts ifup@IF for each allow-hotplug interface at boot (R-CLI-68)
			if r := e.systemctl("mask", "ifup@.service"); r.Err == nil {
				c.Println("masked ifup@.service (udev would start ifupdown for each allow-hotplug interface)")
			}
		}
	}
	e.netplanAside(netplan, dry)
	if dry {
		c.Println("would enable systemd-networkd.service")
	} else if r := e.systemctl("enable", "systemd-networkd.service"); r.Err != nil {
		return c.Failf("systemctl enable systemd-networkd.service: %v", r.Err)
	}
	if e.live && !dry {
		e.forwardingOff()
	}
	clashes := []string{}
	if e.live {
		clashes = e.vlanClashes(node)
	}
	switch {
	case dry:
	case !e.live:
		c.Printf("the system at %s comes up on dmzd's networkd files at its first boot (forwarding stays off until dmzd runs)\n", e.sysRoot)
	case atBoot:
		c.Println("the box comes up on dmzd's networkd files at the next boot: reboot from the console")
	default:
		if r := e.systemctl("start", "systemd-networkd.service"); r.Err != nil {
			return c.Failf("systemctl start systemd-networkd.service: %v", r.Err)
		}
		if changed {
			if r := c.ExecRaw(30*time.Second, apply.Cmd{Argv: []string{"networkctl", "reload"}}); r.Err != nil {
				return c.Failf("networkctl reload: %v", r.Err)
			}
			c.Println("networkd reloaded: `networkctl` and `ip -br addr` show the links")
		}
	}
	for _, x := range clashes {
		c.Println(x)
	}
	return 0
}

// vlanClashes is R-CLI-121's note (field 2026-12-29: lan0 stayed absent): a VLAN of node.yml whose id on its parent is held by another device, one dmzd
// did not make (the installer's or the OS's own), cannot be created beside it: the kernel takes one device per id and parent.
func (e *env) vlanClashes(node *config.Map) []string {
	b, err := os.ReadFile(e.c.RP("/proc/net/vlan/config"))
	if err != nil {
		return nil
	}
	held := map[string]string{} // "parent/id" -> device
	for i, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, "|")
		if i < 2 || len(f) != 3 {
			continue
		}
		held[strings.TrimSpace(f[2])+"/"+strings.TrimSpace(f[1])] = strings.TrimSpace(f[0])
	}
	var out []string
	for _, l := range linkList(node) {
		name := str(get(l, "name"))
		if kindOf(l) != "vlan" {
			continue
		}
		key := fmt.Sprintf("%s/%v", str(get(l, "parent")), get(l, "id"))
		if dev, ok := held[key]; ok && dev != name {
			out = append(out, fmt.Sprintf("note: VLAN %v on %s is held by %s, a device dmzd did not make, so %s cannot come up beside it. From the console: "+
				"`ip link delete %s` (a session on %s drops; %s takes its place), or reboot: only dmzd's files are left to make devices", get(l, "id"), str(get(l, "parent")), dev, name, dev, dev, name))
		}
	}
	return out
}

func baseNames(ps []string) []string {
	out := make([]string, len(ps))
	for i, p := range ps {
		out[i] = filepath.Base(p)
	}
	return out
}

// writeFiles writes each file that differs and removes every *-dmz-* file the render no longer has (the glob an apply owns, R-NET-1). It reports
// whether anything changed.
func (e *env) writeFiles(dir string, files map[string]string, dry bool) bool {
	c := e.c
	changed := false
	verb := func(s string) string {
		if dry {
			return "would " + map[string]string{"wrote": "write", "removed": "remove"}[s]
		}
		return s
	}
	if !dry {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			c.Printf("cannot make %s: %v\n", dir, err)
			return false
		}
	}
	for _, name := range fileList(files) {
		p := filepath.Join(dir, name)
		if old, err := os.ReadFile(p); err == nil && string(old) == files[name] {
			continue
		}
		changed = true
		c.Printf("%s %s\n", verb("wrote"), p)
		if !dry {
			if err := config.AtomicWrite(p, []byte(files[name]), 0o644); err != nil {
				c.Printf("cannot write %s: %v\n", p, err)
			}
		}
	}
	old, _ := filepath.Glob(filepath.Join(dir, "*-dmz-*"))
	for _, p := range old {
		if _, keep := files[filepath.Base(p)]; keep {
			continue
		}
		changed = true
		c.Printf("%s %s\n", verb("removed"), p)
		if !dry {
			_ = os.Remove(p)
		}
	}
	if !changed {
		c.Println("networkd files: no change")
	}
	return changed
}

// asideDir keeps what links apply moved out of the way, to put back by hand (R-CLI-122).
const asideDir = "/var/lib/dmz/links-aside"

// moveForeign moves every other .network, .netdev and .link file of the directory aside: dmzd's files replace them (Q-CLI-28: "overwrite the
// systemd-networkd configs"), and one left behind could still make a device or take a link.
func (e *env) moveForeign(dir string, dry bool) {
	c := e.c
	ents, _ := os.ReadDir(dir)
	for _, en := range ents {
		n := en.Name()
		if strings.Contains(n, "-dmz-") || en.IsDir() {
			continue
		}
		if ext := filepath.Ext(n); ext != ".network" && ext != ".netdev" && ext != ".link" {
			continue
		}
		dst := filepath.Join(e.p(asideDir), "systemd-network", n)
		if dry {
			c.Printf("would move %s aside to %s\n", filepath.Join(dir, n), dst)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err == nil && os.Rename(filepath.Join(dir, n), dst) == nil {
			c.Printf("moved %s aside to %s\n", filepath.Join(dir, n), dst)
		}
	}
}

// netplanAside moves netplan's YAML aside and turns cloud-init's network configuration off, as the takeover does (R-CLI-68): netplan writes networkd
// files of its own at every boot, and cloud-init writes the YAML again.
func (e *env) netplanAside(files []string, dry bool) {
	c := e.c
	for _, f := range files {
		dst := filepath.Join(e.p(asideDir), "netplan", filepath.Base(f))
		if dry {
			c.Printf("would move %s aside to %s\n", f, dst)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err == nil && os.Rename(f, dst) == nil {
			c.Printf("moved %s aside to %s (netplan)\n", f, dst)
		}
	}
	if st, err := os.Stat(e.p("/etc/cloud/cloud.cfg.d")); err == nil && st.IsDir() {
		p := e.p("/etc/cloud/cloud.cfg.d/99-dmz-network.cfg")
		if _, err := os.Stat(p); err == nil {
			return
		}
		if dry {
			c.Printf("would write %s (cloud-init leaves the network alone)\n", p)
			return
		}
		if os.WriteFile(p, []byte("# dmzd: the network is dmzd's (dmzctl links, Q-CLI-28)\nnetwork: {config: disabled}\n"), 0o644) == nil {
			c.Printf("wrote %s (cloud-init leaves the network alone)\n", p)
		}
	}
}

// forwardingOff is R-CLI-121 (owner, 2026-12-29: "without dmzd we should not enable traffic forwading"): on the running system, while dmzd is not active,
// IPv4 and IPv6 forwarding are turned off. dmzd turns them on with the firewall (R-NET-7).
func (e *env) forwardingOff() {
	c := e.c
	if strings.TrimSpace(e.systemctl("is-active", "dmzd.service").Stdout) == "active" {
		return
	}
	for _, k := range []string{"/proc/sys/net/ipv4/ip_forward", "/proc/sys/net/ipv6/conf/all/forwarding"} {
		p := c.RP(k)
		b, err := os.ReadFile(p)
		if err != nil || strings.TrimSpace(string(b)) != "1" {
			continue
		}
		if err := os.WriteFile(p, []byte("0\n"), 0o644); err != nil {
			c.Printf("forwarding is on (%s) and dmzd is not running; it could not be turned off: %v\n", k, err)
			continue
		}
		c.Printf("turned forwarding off (%s): dmzd is not running, and dmzd turns it on with the firewall\n", k)
	}
}
