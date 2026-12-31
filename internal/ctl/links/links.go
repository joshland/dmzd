// SPDX-License-Identifier: GPL-2.0-only

// Package links is `dmzctl links` (Q-CLI-28; R-CLI-120 to R-CLI-122): the node's links (VLANs, trunks, bonds, bridges) built in node.yml by command,
// and the box's systemd-networkd files written from node.yml by dmzd's own renderer, with dmzd and the firewall not running. The admin learns node.yml
// and dmzctl, never a networkd file.
package links

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

var rootFlag = &cli.Flag{Names: []string{"--root"}, Dest: "root", Kind: cli.String, Metavar: "DIR",
	Help: "work on the system mounted at DIR (the Arch or Debian installer's /mnt): write the files, change nothing that runs"}

func applyFlags() []*cli.Flag {
	return []*cli.Flag{rootFlag,
		{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "say what would change and change nothing"},
		{Names: []string{"--at-boot"}, Dest: "at-boot", Kind: cli.Bool, Help: "write the files and disable the other network managers without stopping them: the box comes up on dmzd's files at the next boot"},
	}
}

func editFlags() []*cli.Flag {
	return append(applyFlags(), &cli.Flag{Names: []string{"--no-apply"}, Dest: "no-apply", Kind: cli.Bool, Help: "write node.yml only, not the networkd files"})
}

// Spec is the `links` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "links", Root: cli.RootConfig, Help: "the node's VLANs, trunks, bonds and bridges in node.yml, and the networkd files written from it",
		Desc: "dmzctl links: the node's links, by command. node.yml holds them (links:); dmzctl writes the networkd files from node.yml with dmzd's own\n" +
			"renderer, also when dmzd and the firewall are not running. NICs are named as the box names them; you never type a MAC.\n\n" +
			"  dmzctl links                                         node.yml's links, and whether each device exists now\n" +
			"  dmzctl links add vlan lan0 --on ens16 --id 200       a VLAN on a NIC (the NIC is declared as a trunk when it is not yet)\n" +
			"  dmzctl links add bond bond0 --nics enp1s0,enp2s0     a bond (802.3ad unless --mode)\n" +
			"  dmzctl links add bridge br0 --ports bond0,enp3s0     a bridge\n" +
			"  dmzctl links rm lan0                                 remove a link (refused while something names it)\n" +
			"  dmzctl links role lan0 lan --address 192.168.10.1/24             the LAN on lan0\n" +
			"  dmzctl links role wan0 wan --address 203.0.113.2/29 --gateway 203.0.113.1   the WAN (or --dhcp)\n" +
			"  dmzctl links role mgmt0 interface --address 10.9.0.2/24         a plain interface (nothing admitted on it)\n" +
			"  dmzctl links apply                                   write the networkd files from node.yml\n" +
			"  dmzctl links apply --root /mnt                       the same, from the installer, for the system at /mnt\n\n" +
			"Every address node.yml holds comes up (wan, lan, ha, interfaces): node.yml is trusted. Forwarding is never turned on here: dmzd turns it\n" +
			"on with the firewall, and while dmzd is not running `links apply` turns it off. A node.yml with links and no role yet is allowed; one with\n" +
			"roles is checked whole, with dmzd.yml when it is there.\n\n" +
			"Other network managers (NetworkManager, netctl, Debian's ifupdown, connman, dhcpcd, netplan and cloud-init's network) are disabled: dmzd's\n" +
			"files and theirs cannot both hold a link. While one is running, `links apply` stops and offers --at-boot (written now, in charge at the\n" +
			"next boot) or `dmzctl host takeover` (now, under the dead-man timer).\n",
		Run: runList, Flags: []*cli.Flag{rootFlag},
		Subs: []*cli.Spec{
			{Name: "list", Root: cli.RootConfig, Help: "node.yml's links, and whether each device exists now", Flags: []*cli.Flag{rootFlag}, Run: runList},
			{Name: "add", Root: cli.RootYes, Help: "add a link to node.yml: vlan, bond or bridge",
				Subs: []*cli.Spec{
					{Name: "vlan", Root: cli.RootYes, Help: "a VLAN on a NIC, bond or bridge",
						Flags: append([]*cli.Flag{
							{Names: []string{"--on"}, Dest: "on", Kind: cli.String, Metavar: "PARENT", Help: "the NIC, bond or bridge that carries the tag"},
							{Names: []string{"--id"}, Dest: "id", Kind: cli.String, Metavar: "N", Help: "the VLAN id, 1 to 4094"},
							{Names: []string{"--mtu"}, Dest: "mtu", Kind: cli.String, Metavar: "N", Help: "the MTU (default: the parent's)"},
						}, editFlags()...),
						Args: []*cli.Arg{{Name: "name", N: cli.One, Help: "the VLAN device's name (wan0, lan0, ha0, v200)"}},
						Run:  runAddVLAN},
					{Name: "bond", Root: cli.RootYes, Help: "a bond of NICs",
						Flags: append([]*cli.Flag{
							{Names: []string{"--nics"}, Dest: "nics", Kind: cli.String, Metavar: "A,B", Help: "the member NICs, by name"},
							{Names: []string{"--mode"}, Dest: "mode", Kind: cli.String, Metavar: "M", Help: "802.3ad (default), active-backup, balance-rr, balance-xor, broadcast, balance-tlb, balance-alb"},
						}, editFlags()...),
						Args: []*cli.Arg{{Name: "name", N: cli.One, Help: "the bond's name (bond0)"}},
						Run:  runAddBond},
					{Name: "bridge", Root: cli.RootYes, Help: "a bridge of NICs or links",
						Flags: append([]*cli.Flag{
							{Names: []string{"--ports"}, Dest: "ports", Kind: cli.String, Metavar: "A,B", Help: "the ports: declared links or NICs, by name"},
						}, editFlags()...),
						Args: []*cli.Arg{{Name: "name", N: cli.One, Help: "the bridge's name (br0)"}},
						Run:  runAddBridge},
				}},
			{Name: "rm", Root: cli.RootYes, Help: "remove a link from node.yml (refused while something names it)", Flags: editFlags(),
				Args: []*cli.Arg{{Name: "name", N: cli.One, Help: "the link's name"}}, Run: runRm},
			{Name: "apply", Root: cli.RootYes, Help: "write the networkd files from node.yml (dmzd need not run)", Flags: applyFlags(), Run: runApply},
			{Name: "role", Root: cli.RootYes, Help: "put a role on a link: wan, lan, interface or ha; its address when given",
				Flags: append([]*cli.Flag{
					{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "CIDR", Help: "the box's address on the link, with its prefix"},
					{Names: []string{"--gateway"}, Dest: "gateway", Kind: cli.String, Metavar: "IP", Help: "the WAN's default gateway"},
					{Names: []string{"--dhcp"}, Dest: "dhcp", Kind: cli.Bool, Help: "the WAN's address and gateway by DHCP"},
					{Names: []string{"--dns"}, Dest: "dns", Kind: cli.String, Metavar: "A,B", Help: "the WAN's upstream resolvers"},
					{Names: []string{"--peer"}, Dest: "peer", Kind: cli.String, Metavar: "IP", Help: "the HA link: the other node's address on it"},
					{Names: []string{"--as"}, Dest: "as", Kind: cli.String, Metavar: "ROLE", Help: "the HA link: primary or secondary, this node's place in the pair"},
				}, editFlags()...),
				Args: []*cli.Arg{{Name: "link", N: cli.One, Help: "a link of node.yml (dmzctl links)"}, {Name: "role", N: cli.One, Help: "wan, lan, interface or ha"}},
				Run:  runRole},
			{Name: "legacy", Root: cli.RootYes, Help: "a links: left in dmzd.yml (before 2.5.31, or a dmzd.yml copied from the other node): show, --move or --discard",
				Flags: []*cli.Flag{rootFlag,
					{Names: []string{"--move"}, Dest: "move", Kind: cli.Bool, Help: "they are this box's links: move them to node.yml"},
					{Names: []string{"--discard"}, Dest: "discard", Kind: cli.Bool, Help: "they are not this box's (another node's, from a copied dmzd.yml): remove them from dmzd.yml"}},
				Run: runLegacy},
		},
	}
}

// env is where a run works: the target root (--root, else $DMZ_ROOT) and whether it is the running system.
type env struct {
	c       *cli.Ctx
	root    string // "" or the target root
	live    bool   // the running system (no --root)
	sysRoot string // --root as given, for systemctl --root=
}

func envOf(c *cli.Ctx, a *cli.Args) *env {
	if r := a.Str("root"); r != "" { // `--root /` inside arch-chroot: the target is /, and nothing runs (systemctl --root=/)
		return &env{c: c, root: strings.TrimRight(r, "/"), sysRoot: r}
	}
	return &env{c: c, root: strings.TrimRight(c.Root(), "/"), live: true}
}

// p is a path of the target system.
func (e *env) p(path string) string {
	if e.root == "" {
		return path
	}
	return e.root + "/" + strings.TrimLeft(path, "/")
}

func (e *env) nodePath() string { return e.p("/etc/dmz/" + config.NodeFile) }
func (e *env) mainPath() string { return e.p("/etc/dmz/" + config.MainFile) }

// loadNode reads node.yml; a missing one is an empty document when create is true.
func (e *env) loadNode(create bool) (*config.Map, error) {
	b, err := os.ReadFile(e.nodePath())
	if os.IsNotExist(err) && create {
		return config.NewMap(), nil
	}
	if err != nil {
		if os.IsNotExist(err) {
			return nil, cli.Errorf("no %s yet: `dmzctl links add ...` starts one, `dmzctl migrate` writes one from a *Sense export", e.nodePath())
		}
		return nil, cli.Errorf("cannot read %s: %v", e.nodePath(), err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		return nil, cli.Errorf("%s: %v", e.nodePath(), err)
	}
	m, ok := doc.(*config.Map)
	if !ok {
		if doc == nil {
			return config.NewMap(), nil
		}
		return nil, cli.Errorf("%s must be a YAML mapping", e.nodePath())
	}
	return m, nil
}

func get(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}

func str(v any) string { s, _ := v.(string); return s }

func linkList(node *config.Map) []*config.Map {
	var out []*config.Map
	l, _ := get(node, "links").([]any)
	for _, x := range l {
		if m, ok := x.(*config.Map); ok {
			out = append(out, m)
		}
	}
	return out
}

func findLink(node *config.Map, name string) *config.Map {
	for _, l := range linkList(node) {
		if str(get(l, "name")) == name {
			return l
		}
	}
	return nil
}

func kindOf(l *config.Map) string {
	if k := str(get(l, "kind")); k != "" {
		return k
	}
	return "ethernet"
}

// runList is R-CLI-120: one line per link of node.yml, its kind, what carries it, and whether the device exists on the running system.
func runList(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	node, err := e.loadNode(false)
	if err != nil {
		return c.Fail(err)
	}
	ls := linkList(node)
	if len(ls) == 0 {
		c.Printf("node.yml declares no links (%s). `dmzctl links add vlan NAME --on NIC --id N` adds one.\n", e.nodePath())
		return 0
	}
	w := [4]int{4, 4, 2, 6}
	rows := [][4]string{{"NAME", "KIND", "ON", "DEVICE"}}
	for _, l := range ls {
		name, on := str(get(l, "name")), ""
		switch kindOf(l) {
		case "vlan":
			on = fmt.Sprintf("%s id %v", str(get(l, "parent")), get(l, "id"))
		case "ethernet":
			if mt, ok := get(l, "match").(*config.Map); ok {
				on = "NIC " + str(get(mt, "name")) + str(get(mt, "mac"))
			}
		default:
			var ms []string
			for _, x := range anyList(get(l, "members")) {
				ms = append(ms, memberName(x))
			}
			on = strings.Join(ms, ",")
		}
		dev := "absent"
		if _, err := os.Stat(c.RP("/sys/class/net/" + name)); err == nil {
			dev = "present"
		}
		if !e.live {
			dev = "-"
		}
		rows = append(rows, [4]string{name, kindOf(l), on, dev})
	}
	for _, r := range rows {
		for i := range r {
			if len(r[i]) > w[i] {
				w[i] = len(r[i])
			}
		}
	}
	for _, r := range rows {
		c.Printf("%-*s  %-*s  %-*s  %s\n", w[0], r[0], w[1], r[1], w[2], r[2], r[3])
	}
	return 0
}

func anyList(v any) []any { l, _ := v.([]any); return l }

func memberName(x any) string {
	switch v := x.(type) {
	case string:
		return v
	case *config.Map:
		if s := str(get(v, "link")); s != "" {
			return s
		}
		if mt, ok := get(v, "match").(*config.Map); ok {
			return str(get(mt, "name")) + str(get(mt, "mac"))
		}
	}
	return "?"
}

// nicMatch is a NIC named as the box names it (R-CLI-120: never a MAC from the admin): {match: {name: NIC}}.
func nicMatch(nic string) *config.Map {
	mt := config.NewMap()
	mt.Set("name", nic)
	m := config.NewMap()
	m.Set("match", mt)
	return m
}

// checkName refuses a name that is no Linux interface name, or one node.yml already uses for a link.
func checkName(node *config.Map, name string) error {
	if name == "" || len(name) > 15 || strings.ContainsAny(name, "/ \t:") || name == "." || name == ".." {
		return cli.Errorf("%q is not an interface name (at most 15 characters, no '/', ':' or space)", name)
	}
	if findLink(node, name) != nil {
		return cli.Errorf("node.yml has a link %q already (dmzctl links rm %s removes it)", name, name)
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func appendLink(node *config.Map, l *config.Map) {
	node.Set("links", append(anyList(get(node, "links")), l))
}

// isNIC: a physical NIC of the box (it has a device directory); in an installer chroot the host's /sys is the box's.
func (e *env) isNIC(name string) bool {
	_, err := os.Stat(e.c.RP("/sys/class/net/" + name + "/device"))
	return err == nil
}

// ensureNIC declares a parent named on the command line: a declared link is used as it is, a NIC of the box is declared as a trunk that keeps its name
// (R-MIG-27: no rename), and anything else is refused.
func (e *env) ensureNIC(node *config.Map, name string) (string, error) {
	if findLink(node, name) != nil {
		return "", nil
	}
	if !e.isNIC(name) {
		return "", cli.Errorf("%q is neither a link of node.yml nor a NIC of this box (ls /sys/class/net)", name)
	}
	l := nicMatch(name)
	n := config.NewMap()
	n.Set("name", name)
	n.Set("kind", "ethernet")
	n.Set("match", get(l, "match"))
	appendLink(node, n)
	return fmt.Sprintf("declared the NIC %s as a link (it keeps its name)", name), nil
}

func runAddVLAN(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	name, on := a.Str("name"), a.Str("on")
	id, err := strconv.Atoi(a.Str("id"))
	if on == "" || a.Str("id") == "" || err != nil || id < 1 || id > 4094 {
		return c.Failf("usage: dmzctl links add vlan NAME --on PARENT --id N (N from 1 to 4094)")
	}
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if err := checkName(node, name); err != nil {
			return nil, err
		}
		for _, l := range linkList(node) {
			if kindOf(l) == "vlan" && str(get(l, "parent")) == on && fmt.Sprint(get(l, "id")) == strconv.Itoa(id) {
				return nil, cli.Errorf("VLAN %d on %s is %s already", id, on, str(get(l, "name")))
			}
		}
		var said []string
		s, err := e.ensureNIC(node, on)
		if err != nil {
			return nil, err
		}
		if s != "" {
			said = append(said, s)
		}
		l := config.NewMap()
		l.Set("name", name)
		l.Set("kind", "vlan")
		l.Set("parent", on)
		l.Set("id", int64(id))
		if m := a.Str("mtu"); m != "" {
			n, err := strconv.Atoi(m)
			if err != nil {
				return nil, cli.Errorf("--mtu %q is not a number", m)
			}
			l.Set("mtu", int64(n))
		}
		appendLink(node, l)
		return append(said, fmt.Sprintf("added VLAN %s: id %d on %s", name, id, on)), nil
	})
}

// members are the --nics/--ports entries: a declared link by `link:`, a NIC of the box by its name.
func (e *env) members(node *config.Map, names []string) ([]any, error) {
	var out []any
	for _, n := range names {
		if findLink(node, n) != nil {
			m := config.NewMap()
			m.Set("link", n)
			out = append(out, m)
			continue
		}
		if !e.isNIC(n) {
			return nil, cli.Errorf("%q is neither a link of node.yml nor a NIC of this box (ls /sys/class/net)", n)
		}
		out = append(out, nicMatch(n))
	}
	return out, nil
}

var bondModes = []string{"802.3ad", "active-backup", "balance-rr", "balance-xor", "broadcast", "balance-tlb", "balance-alb"}

func runAddBond(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	name, nics := a.Str("name"), splitList(a.Str("nics"))
	mode := a.Str("mode")
	if mode == "" {
		mode = "802.3ad"
	}
	ok := false
	for _, m := range bondModes {
		ok = ok || m == mode
	}
	if !ok {
		return c.Failf("--mode %q: one of %s", mode, strings.Join(bondModes, ", "))
	}
	if len(nics) < 1 {
		return c.Failf("usage: dmzctl links add bond NAME --nics A,B [--mode M]")
	}
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if err := checkName(node, name); err != nil {
			return nil, err
		}
		ms, err := e.members(node, nics)
		if err != nil {
			return nil, err
		}
		l := config.NewMap()
		l.Set("name", name)
		l.Set("kind", "bond")
		l.Set("mode", mode)
		l.Set("miimon", int64(100))
		l.Set("members", ms)
		appendLink(node, l)
		return []string{fmt.Sprintf("added bond %s (%s) of %s", name, mode, strings.Join(nics, ", "))}, nil
	})
}

func runAddBridge(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	name, ports := a.Str("name"), splitList(a.Str("ports"))
	if len(ports) < 1 {
		return c.Failf("usage: dmzctl links add bridge NAME --ports A,B")
	}
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if err := checkName(node, name); err != nil {
			return nil, err
		}
		ms, err := e.members(node, ports)
		if err != nil {
			return nil, err
		}
		l := config.NewMap()
		l.Set("name", name)
		l.Set("kind", "bridge")
		l.Set("members", ms)
		appendLink(node, l)
		return []string{fmt.Sprintf("added bridge %s of %s", name, strings.Join(ports, ", "))}, nil
	})
}

// refsTo lists what in node.yml still names the link: a VLAN on it, a bond or bridge it is a member of, a role on it.
func refsTo(node *config.Map, name string) []string {
	var out []string
	for _, l := range linkList(node) {
		ln := str(get(l, "name"))
		if kindOf(l) == "vlan" && str(get(l, "parent")) == name {
			out = append(out, "the VLAN "+ln)
		}
		for _, x := range anyList(get(l, "members")) {
			if memberName(x) == name {
				out = append(out, "the "+kindOf(l)+" "+ln)
			}
		}
	}
	var walk func(path string, v any)
	walk = func(path string, v any) {
		switch t := v.(type) {
		case *config.Map:
			for _, k := range t.Keys() {
				ks := fmt.Sprint(k)
				x, _ := t.Get(k)
				if (ks == "link" || ks == "via") && str(x) == name {
					out = append(out, path)
				}
				walk(path+"."+ks, x)
			}
		case []any:
			for i, x := range t {
				walk(fmt.Sprintf("%s[%d]", path, i), x)
			}
		}
	}
	for _, k := range []string{"wan", "lan", "ha", "interfaces", "uplinks"} {
		walk(k, get(node, k))
	}
	sort.Strings(out)
	return out
}

func runRm(c *cli.Ctx, a *cli.Args) int {
	e := envOf(c, a)
	name := a.Str("name")
	return e.edit(a, func(node *config.Map) ([]string, error) {
		if findLink(node, name) == nil {
			return nil, cli.Errorf("node.yml has no link %q", name)
		}
		if r := refsTo(node, name); len(r) > 0 {
			return nil, cli.Errorf("%s is still named by %s: change those first", name, strings.Join(r, ", "))
		}
		var keep []any
		for _, l := range linkList(node) {
			if str(get(l, "name")) != name {
				keep = append(keep, l)
			}
		}
		if len(keep) == 0 {
			node.Delete("links")
		} else {
			node.Set("links", keep)
		}
		return []string{"removed the link " + name}, nil
	})
}

// edit is R-CLI-120: node.yml changed, checked (validate.LinksOnly or the whole document), shown, backed up to node.yml.bak and written; then the networkd
// files are written from it (R-CLI-121) unless --no-apply.
func (e *env) edit(a *cli.Args, mut func(*config.Map) ([]string, error)) int {
	c := e.c
	if msg := e.legacy(); msg != "" {
		return c.Failf("%s", msg)
	}
	node, err := e.loadNode(true)
	if err != nil {
		return c.Fail(err)
	}
	before, err := cli.Dump(node)
	if err != nil {
		return c.Fail(err)
	}
	next := config.Clone(node).(*config.Map)
	said, err := mut(next)
	if err != nil {
		return c.Fail(err)
	}
	miss := e.missing(next) // R-CLI-124: a role or an address not yet set: node.yml is written, the files wait until it is whole
	if miss != nil {
		if errs := validate.LinksOnly(next); len(errs) > 0 {
			return c.Fail(problems("node.yml", errs))
		}
	} else if _, err := e.render(next); err != nil {
		return c.Fail(err)
	}
	after, err := cli.Dump(next)
	if err != nil {
		return c.Fail(err)
	}
	if a.Bool("dry-run") {
		fmt.Fprint(c.Stdout, cli.UnifiedDiff(before, after, "node.yml", "proposed", 3))
		return 0
	}
	if err := os.MkdirAll(filepath.Dir(e.nodePath()), 0o755); err != nil {
		return c.Fail(err)
	}
	if old, err := os.ReadFile(e.nodePath()); err == nil {
		if err := config.AtomicWrite(e.nodePath()+".bak", old, 0o600); err != nil {
			return c.Fail(err)
		}
	}
	if err := config.AtomicWrite(e.nodePath(), []byte(after), 0o644); err != nil {
		return c.Fail(err)
	}
	for _, s := range said {
		c.Println(s)
	}
	c.Printf("wrote %s\n", e.nodePath())
	if miss != nil {
		c.Println(missingText(miss))
		return 0
	}
	if a.Bool("no-apply") {
		c.Println("networkd files not written (--no-apply): `dmzctl links apply` writes them")
		return 0
	}
	return e.apply(a)
}

func (e *env) loadMain() (*config.Map, error) {
	b, err := os.ReadFile(e.mainPath())
	if err != nil {
		return nil, err
	}
	doc, err := config.Parse(b)
	if err != nil {
		return nil, cli.Errorf("%s: %v", e.mainPath(), err)
	}
	m, _ := doc.(*config.Map)
	return m, nil
}

func runApply(c *cli.Ctx, a *cli.Args) int { return envOf(c, a).apply(a) }

// fileList is the names of a set of files, sorted.
func fileList(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
