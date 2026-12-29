// SPDX-License-Identifier: GPL-2.0-only

// Package fasttakeover is `dmzctl takeover` (R-CLI-70 to R-CLI-72, Q-CLI-18): the first command on a base-installed box. It names the NICs, numbers the
// management address, writes a minimal validated node.yml and dmzd.yml (R-CLI-101) and runs the takeover with its auto-confirm; provisioning follows.
package fasttakeover

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

func init() {
	cli.Register(Spec())
	host.AfterAutoConfirm = startProvisioning
}

// Test seams: the terminal test, the user id, and the provisioning start (`dmzctl provision start`, built apart).
var (
	isTerminal = func(r io.Reader) bool {
		f, ok := r.(*os.File)
		if !ok {
			return false
		}
		st, err := f.Stat()
		return err == nil && st.Mode()&fs.ModeCharDevice != 0
	}
	geteuid        = os.Geteuid
	provisionStart = func(c *cli.Ctx, addr string) int {
		return cli.Execute(c, cli.Root(c.Prog), []string{"provision", "start", "--address", addr})
	}
)

// Spec is the `takeover` command.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "takeover", Root: cli.RootYes, Help: "the first command on a new box: name the NICs, number the management address, take over, start provisioning",
		Desc: "dmzctl takeover: from a base-installed Arch box to dmzd managing it, in one command (R-CLI-70 to R-CLI-72).\n\n" +
			"It writes a minimal node.yml (hostname, the WAN as it is now, the management address on the LAN NIC; no DHCP or DNS) and dmzd.yml (the firewall: ssh and the API open from that LAN),\n" +
			"takes the interfaces over under the dead-man timer, verifies the box and confirms by itself, starts dmzd and then provisioning.\n" +
			"Run it at the console: every NIC is renamed and each link drops briefly.\n",
		Flags: []*cli.Flag{
			{Names: []string{"--wan"}, Dest: "wan", Kind: cli.String, Metavar: "NIC", Help: "the WAN NIC (name or MAC); prompted at a terminal; the default-route NIC is only a hint (R-CLI-70, Q-CLI-21)"},
			{Names: []string{"--lan"}, Dest: "lan", Kind: cli.String, Metavar: "NIC", Help: "the management NIC (name or MAC); prompted at a terminal when missing"},
			{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "CIDR", Help: "the management address on that NIC, e.g. 192.168.10.1/24"},
			{Names: []string{"--hostname"}, Dest: "hostname", Kind: cli.String, Metavar: "NAME", Help: "the hostname (default: the cleaned machine name)"},
			{Names: []string{"--replace"}, Dest: "replace", Kind: cli.Bool, Help: "replace an existing gateway.yml (a restore point is taken first)"},
			{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "print the configuration and change nothing"},
			{Names: []string{"--no-auto-confirm"}, Dest: "no-auto-confirm", Kind: cli.Bool, Help: "leave the confirm to a second session (dmzctl host confirm)"},
			{Names: []string{"--window"}, Dest: "window", Kind: cli.String, Default: "10", Metavar: "MIN", Help: "minutes before the box rolls back by itself (1 to 60)"},
			{Names: []string{"--keep"}, Dest: "keep", Kind: cli.Append, Metavar: "UNIT", Help: "do not stop this unit (repeatable)"},
		},
		Run: run,
	}
}

// Params are what the minimal configuration is made of.
type Params struct {
	Hostname string
	Net      *host.Net
	WAN, LAN host.NIC
	Address  netip.Prefix
}

// pickWAN is the NIC of the default route (R-CLI-70); with no default route, the first NIC that has an address.
func pickWAN(n *host.Net) (host.NIC, bool) {
	for _, nic := range n.NICs {
		if nic.Name == n.Default {
			return nic, true
		}
	}
	for _, nic := range n.NICs {
		if nic.Addr.IsValid() {
			return nic, true
		}
	}
	return host.NIC{}, false
}

// MinimalYAML is the configuration of R-CLI-70.
func MinimalYAML(p Params) string {
	n, wan := p.Net, p.WAN
	var b strings.Builder
	b.WriteString("# Minimal configuration written by `dmzctl takeover` (R-CLI-70). The full configuration is made in webbs or with Terraform.\n")
	b.WriteString("schema_version: 2\n")
	fmt.Fprintf(&b, "hostname: %s\n", p.Hostname)
	fmt.Fprintf(&b, "wan:\n  match: {mac: \"%s\"}\n  name: wan0\n  mode: gateway\n", wan.MAC)
	isDefault := wan.Name == n.Default // the default route's learning (DHCP) and next hop belong to its NIC only (Q-CLI-21)
	switch {
	case wan.Dynamic || (isDefault && n.DHCPDef) || !wan.Addr.IsValid():
		b.WriteString("  address: dhcp\n")
	default:
		fmt.Fprintf(&b, "  address: %s\n", wan.Addr)
		if n.Gateway.IsValid() && (isDefault || wan.Addr.Masked().Contains(n.Gateway)) {
			fmt.Fprintf(&b, "  gateway: %s\n", n.Gateway)
		}
	}
	// the box's DNS servers now, for a DHCP WAN too: with dns off the apply writes /etc/resolv.conf from wan.dns (R-APPLY-40) and the WAN's networkd
	// file never takes DNS from a lease (UseDNS=no), so without them the box resolves only through resolved's public fallback (local KVM test 2026-11-22)
	if len(n.DNS) > 0 {
		var s []string
		for _, ip := range n.DNS {
			s = append(s, ip.String())
		}
		fmt.Fprintf(&b, "  dns: [%s]\n", strings.Join(s, ", "))
	}
	// an old firewall may still serve the LAN: no DHCP, no DNS (R-CLI-70)
	fmt.Fprintf(&b, "lan:\n  match: {mac: \"%s\"}\n  name: lan0\n  address: %s\n  dhcp: {enabled: false}\n  dns: {enabled: false}\n", p.LAN.MAC, p.Address)
	wanLocal, hold := "[icmp]", ""
	if n.Mgmt != "" && n.Mgmt == wan.Name {
		wanLocal, hold = "[icmp, ssh]", "  hold_ssh: all\n"
	}
	fmt.Fprintf(&b, "firewall:\n  lan_to_wan: allow\n  wan_to_local: %s\n  lan_to_local: [ssh, icmp, api]\n%s", wanLocal, hold)
	return b.String()
}

// nicList lists the NICs other than the WAN (the choices for the management LAN) with their MACs.
func nicList(n *host.Net, wan host.NIC) (list []host.NIC, text string) {
	var b strings.Builder
	for _, nic := range n.NICs {
		if nic.Name == wan.Name {
			continue
		}
		list = append(list, nic)
		fmt.Fprintf(&b, "  %s  %s\n", nic.Name, nic.MAC)
	}
	return list, b.String()
}

// allNICs lists every NIC for the choice of the WAN: MAC, current IPv4 address, and a mark on the one that holds the default route.
func allNICs(n *host.Net) string {
	var b strings.Builder
	for _, nic := range n.NICs {
		addr := "no address"
		if nic.Addr.IsValid() {
			addr = nic.Addr.String()
		}
		mark := ""
		if nic.Name == n.Default {
			mark = "  <- default route"
		}
		fmt.Fprintf(&b, "  %s  %s  %s%s\n", nic.Name, nic.MAC, addr, mark)
	}
	return b.String()
}

func findNIC(list []host.NIC, s string) (host.NIC, bool) {
	for _, nic := range list {
		if nic.Name == s || strings.EqualFold(nic.MAC, s) {
			return nic, true
		}
	}
	return host.NIC{}, false
}

// parseAddress validates the management address: an IPv4 host address in CIDR form that does not overlap the WAN network (R-CLI-70).
func parseAddress(s string, wan host.NIC) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(s))
	if err != nil || !p.Addr().Is4() {
		return p, fmt.Errorf("%q is not an IPv4 address in CIDR form (for example 192.168.10.1/24)", s)
	}
	if p.Bits() < 8 || p.Bits() > 30 {
		return p, fmt.Errorf("%s: the prefix length must be 8 to 30", p)
	}
	if wan.Addr.IsValid() && wan.Addr.Masked().Overlaps(p.Masked()) {
		return p, fmt.Errorf("%s overlaps the WAN network %s: choose another network for the management LAN", p, wan.Addr.Masked())
	}
	return p, nil
}

func journalOn(c *cli.Ctx, argv []string) { // R-CLI-71: the takeover switches the journal on for its own run
	if c.Journal.Op() != "" {
		return
	}
	env := c.Env
	c.Journal = journal.Open(c.Root(), func(k string) string {
		if k == "DMZ_JOURNAL" {
			return "1"
		}
		return env(k)
	}, c.Prog, argv, c.Now)
	c.Runner = c.Journal.Wrap(c.Runner)
}

func run(c *cli.Ctx, a *cli.Args) int {
	if c.Root() == "" && geteuid() != 0 {
		return c.Failf("dmzctl takeover must run as root (sudo dmzctl takeover)")
	}
	window, err := strconv.Atoi(a.Str("window"))
	if err != nil || window < 1 || window > 60 {
		return c.Failf("--window must be 1 to 60 minutes")
	}
	path := c.ConfigPath(a)
	// R-CLI-101: on the default path the takeover writes the two files of the split layout, node.yml and dmzd.yml; a path given with -c is one file as before
	split := a.Str("config") == "" && c.Env("DMZ_CONFIG") == ""
	dir := filepath.Dir(path)
	existing := []string{path}
	if split {
		existing = []string{filepath.Join(dir, config.LegacyFile), filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)}
		path = filepath.Join(dir, config.MainFile)
	}
	exists := false
	for _, p := range existing {
		if _, err := os.Stat(p); err == nil {
			exists = true
		}
	}
	if exists && !a.Bool("replace") {
		return c.Failf("%s exists: this command is for a box with no configuration yet. Use --replace to replace it (a restore point is taken first), or `dmzctl host takeover` to take over with it", strings.Join(existing, " or "))
	}
	if v := vlanDevices(c); len(v) > 0 { // report-180: a VLAN device carries its parent's MAC; the minimal configuration binds whole NICs
		return c.Failf("this box has VLAN devices (%s): the fast takeover binds whole NICs, and a VLAN is not one. For a box whose networks are VLANs on one NIC, "+
			"write the configuration with the trunk and its VLANs, then take over with it:\n"+
			"  from a *Sense export:  dmzctl migrate opnsense --in config.xml --nic <NIC>=wan --nic <NIC>=lan [--mgmt-vlan ID=ADDRESS/PREFIX]\n"+
			"  by command:            dmzctl links add vlan NAME --on <NIC> --id N   (node.yml; dmzctl links -h)\n"+
			"then:  dmzctl host takeover   (it replaces these VLAN devices with dmzd's; docs/install/SENSE-HA-TAKEOVER.md)", strings.Join(v, ", "))
	}
	n, err := host.Discover(c)
	if err != nil {
		return c.Fail(err)
	}
	hint, hintOK := pickWAN(n)
	if !hintOK {
		return c.Failf("no ethernet interface was found")
	}
	tty := isTerminal(c.Stdin)
	in := bufio.NewReader(c.Stdin)
	ask := func(q string) string {
		fmt.Fprint(c.Stdout, q)
		s, _ := in.ReadString('\n')
		return strings.TrimSpace(s)
	}
	lanArg, addrArg := a.Str("lan"), a.Str("address")
	// R-CLI-70, Q-CLI-21: the admin names the WAN. The NIC of the default route is a hint: it is where this box reaches the internet now, which need not be the
	// WAN of the finished firewall (a staged unit whose upstream is on its future LAN side).
	var wan host.NIC
	switch wanArg := a.Str("wan"); {
	case wanArg != "":
		w, found := findNIC(n.NICs, wanArg)
		if !found {
			return c.Failf("%q is not a NIC of this box. The NICs:\n%s", wanArg, allNICs(n))
		}
		wan = w
	case tty:
		c.Printf("The NICs of this box:\n%s", allNICs(n))
		ans := ask("WAN NIC (name or MAC) [" + hint.Name + "]: ")
		if ans == "" {
			ans = hint.Name
		}
		w, found := findNIC(n.NICs, ans)
		if !found {
			return c.Failf("%q is not a NIC of this box", ans)
		}
		wan = w
	default:
		wan = hint
		if l, found := findNIC(n.NICs, lanArg); lanArg != "" && found && l.Name == hint.Name && len(n.NICs) > 1 {
			return c.Failf("%s is not a NIC that can be the management LAN: it holds the default route, which takes it for the WAN. If it is the LAN, name the WAN with --wan NIC. The NICs:\n%s", lanArg, allNICs(n))
		}
	}
	lans, listing := nicList(n, wan)
	if len(lans) == 0 {
		return c.Failf("this box has one ethernet interface (%s): dmzd needs a second one for the management LAN", wan.Name)
	}
	if (lanArg == "" || addrArg == "") && !tty {
		return c.Failf("no terminal and no --lan/--address. The NICs other than the WAN (%s):\n%sRun:  dmzctl takeover --wan %s --lan %s --address CIDR   (CIDR: the management address, for example 192.168.10.1/24)", wan.Name, listing, wan.Name, lans[0].Name)
	}
	if lanArg == "" {
		c.Printf("The WAN is %s (%s). The NICs for the management LAN:\n%s", wan.Name, wan.MAC, listing)
		lanArg = ask("Management NIC (name or MAC): ")
	}
	lan, ok := findNIC(lans, lanArg)
	if !ok {
		return c.Failf("%q is not a NIC that can be the management LAN. The choices:\n%s", lanArg, listing)
	}
	var addr netip.Prefix
	for {
		if addrArg == "" {
			addrArg = ask("Management address on " + lan.Name + " (CIDR, for example 192.168.10.1/24): ")
		}
		addr, err = parseAddress(addrArg, wan)
		if err == nil {
			break
		}
		if !tty || a.Str("address") != "" {
			return c.Fail(err)
		}
		fmt.Fprintf(c.Stderr, "%v\n", err)
		addrArg = ""
	}
	if n.Mgmt != "" && n.Mgmt == lan.Name {
		fmt.Fprintf(c.Stderr, "Note: your ssh session arrives on %s, which becomes the management LAN with the address %s. The link drops when it is renamed and renumbered: reconnect to %s. The dead-man timer rolls the box back if the takeover is not confirmed.\n", lan.Name, addr, addr.Addr())
	}
	host_ := a.Str("hostname")
	if host_ == "" {
		host_ = host.CleanHostname(n.Hostname)
	} else if host_ != host.CleanHostname(host_) {
		return c.Failf("--hostname %q: one lowercase label of letters, digits and hyphens", host_)
	}
	yml := MinimalYAML(Params{Hostname: host_, Net: n, WAN: wan, LAN: lan, Address: addr})
	doc, err := config.Parse([]byte(yml))
	if err == nil {
		_, err = model.Resolve(doc)
	}
	if err != nil {
		return c.Failf("the minimal configuration does not validate, nothing was changed: %v\n%s", err, yml)
	}
	if a.Bool("dry-run") {
		c.Printf("%s", yml)
		fmt.Fprintf(c.Stderr, "dry run: nothing was written or changed. Without --dry-run this is written to %s and `host takeover --rename-links` follows.\n", path)
		return 0
	}
	journalOn(c, []string{"takeover"})
	olds := map[string][]byte{} // what each file held before, to put it back (or remove it) when the takeover does not complete
	for _, p := range existing {
		if b, err := os.ReadFile(p); err == nil {
			olds[p] = b
		}
	}
	if exists {
		restorepoint.Safe(c.Root(), "install", c.Now(), c.Stderr, restorepoint.Options{}) // R-CLI-55
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return c.Fail(err)
	}
	written := []string{path}
	if split {
		np, mp, err := config.WritePair(dir, []byte(yml), 0o640)
		if err != nil {
			return c.Fail(err)
		}
		written = []string{np, mp}
		path = mp
		if _, ok := olds[existing[0]]; ok { // a replaced one-file configuration: the pair is the configuration now, the old file is kept beside it
			_ = os.Rename(existing[0], existing[0]+".bak-"+c.Now().Format("20060102"))
		}
	} else if err := os.WriteFile(path, []byte(yml), 0o640); err != nil {
		return c.Fail(err)
	}
	c.Journal.Event("step", "takeover: wrote the minimal configuration "+strings.Join(written, ", "))
	c.Printf("wrote %s (WAN %s, management %s on %s)\n", strings.Join(written, " and "), wan.Name, addr, lan.Name)

	args := []string{"-c", path, "host", "takeover", "--rename-links", "--window", strconv.Itoa(window)}
	for _, k := range a.List("keep") {
		args = append(args, "--keep", k)
	}
	if !a.Bool("no-auto-confirm") {
		args = append(args, "--auto-confirm")
	}
	root := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE"}}, Subs: []*cli.Spec{host.Spec()}}
	if rc := cli.Execute(c, root, args); rc != 0 {
		// nothing stays half done: the box was rolled back (or never changed), so the configuration goes too and a second run needs no --replace
		for _, p := range written {
			if b, ok := olds[p]; ok {
				_ = os.WriteFile(p, b, 0o640)
			} else {
				_ = os.Remove(p)
			}
		}
		if split { // the one-file configuration that was moved aside comes back
			legacy := existing[0]
			if b, ok := olds[legacy]; ok {
				_ = os.Remove(legacy + ".bak-" + c.Now().Format("20060102"))
				_ = os.WriteFile(legacy, b, 0o640)
			}
		}
		fmt.Fprintln(c.Stderr, "the takeover did not complete; the configuration this command wrote was removed again. Fix the cause above and run `dmzctl takeover` again.")
		return rc
	}
	if a.Bool("no-auto-confirm") {
		c.Printf("\nThe takeover waits for you: open a second session on %s, then run  dmzctl host confirm  within %d minutes (it also starts dmzd).\n", addr.Addr(), window)
	}
	return 0
}

// startProvisioning starts provisioning after the auto-confirm. It runs in the detached unit (host.AfterAutoConfirm); a failure is a note, never an
// error: the box is taken over and confirmed.
func startProvisioning(c *cli.Ctx, m *model.Model) {
	if len(m.Lans) == 0 || m.Lans[0].Addr == nil {
		return
	}
	addr := m.Lans[0].Addr.Addr.String()
	c.Journal.Event("step", "takeover: provision start --address "+addr)
	if rc := provisionStart(c, addr); rc != 0 {
		// the unit's output is not where an admin looks: the journal holds the step and its result (rig 1b run 1358, report-109)
		c.Journal.Event("step", fmt.Sprintf("takeover: provisioning did not start (exit %d): run dmzctl provision start --address %s", rc, addr))
		c.Printf("provisioning did not start: run dmzctl provision start --address %s\n", addr)
	}
}

// vlanDevices is the VLAN devices of the box with their parents (`ens16.100 on ens16`), from /proc/net/vlan/config (report-180): its lines after the two
// header lines are `<name> | <id> | <parent>`. No file (no 8021q module loaded) is no VLAN device. A VLAN that dmzd's own .netdev file makes (written by
// `dmzctl links`, R-CLI-121) is not listed.
func vlanDevices(c *cli.Ctx) []string {
	b, err := os.ReadFile(c.RP("/proc/net/vlan/config"))
	if err != nil {
		return nil
	}
	var out []string
	for i, line := range strings.Split(string(b), "\n") {
		f := strings.Split(line, "|")
		if i < 2 || len(f) != 3 {
			continue
		}
		name := strings.TrimSpace(f[0])
		if m, _ := filepath.Glob(c.RP("/etc/systemd/network/*-dmz-link-" + name + ".netdev")); len(m) > 0 {
			continue // Q-CLI-28: made by dmzd's own file (dmzctl links), not a foreign device
		}
		out = append(out, name+" on "+strings.TrimSpace(f[2]))
	}
	return out
}
