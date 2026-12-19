// SPDX-License-Identifier: GPL-2.0-only

// Package iface is `dmzctl iface` (Q-CLI-22): list the NICs of the box with the role each holds in the configuration, and change which NIC holds a role.
// An admin works with interface names; node.yml matches by MAC, so the MAC is read from the system and written for the admin (R-CLI-108, R-CLI-109).
package iface

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/change"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

func init() { cli.Register(Spec()) }

var macRE = regexp.MustCompile(`^([0-9a-f]{2}:){5}[0-9a-f]{2}$`)

// virtual names are never a role's NIC: the loopback and the devices dmzd and the container tools make.
var virtual = regexp.MustCompile(`^(lo|docker\d*|veth.*|br-.*|virbr.*|vnet.*|wg.*|tun.*|tap.*|dummy.*|wgadm-.*|he-.*|dmz-.*|ha0\.\d+)$`)

// Spec is the `iface` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "iface", Root: cli.RootYes, Help: "the box's NICs and which role each holds (list, rename, assign, add, rm)",
		Desc: "dmzctl iface: NICs by name. node.yml matches a NIC by its MAC; you never type one.\n\n" +
			"  dmzctl iface list                       one line per NIC, like `ip -br link`, with its role\n" +
			"  dmzctl iface rename [ROLE] [--dry-run]  give each NIC its configured name now (`renamed to NAME` in the list); no apply, no HA secrets\n" +
			"  dmzctl iface assign wan enp3s0          the WAN role now sits on the NIC enp3s0 (its MAC is written to node.yml)\n" +
			"  dmzctl iface assign ha ens20 --dry-run  show the change and write nothing\n\n" +
			"  dmzctl iface add guest enp4s0 --address 10.30.0.1/24   a new LAN zone on a free NIC\n" +
			"  dmzctl iface rm guest                   release the zone's NIC (refused while something still names the zone)\n\n" +
			"A role is wan, lan (a zone's name when there are several) or ha. A NIC that another role holds is refused. After a change the NIC must be\n" +
			"renamed to the configured name: from the console run `dmzctl iface rename` (each link drops briefly).\n",
		Subs: []*cli.Spec{
			{Name: "list", Root: cli.RootConfig, Help: "every NIC with its state, MAC and role", Run: runList},
			{Name: "rename", Root: cli.RootYes, Help: "give each role's NIC its configured name now (runtime, no apply)",
				Flags: []*cli.Flag{{Names: []string{"--dry-run"}, Dest: "dry-run", Kind: cli.Bool, Help: "show the plan and change nothing"}, {Names: []string{"--yes"}, Dest: "yes", Kind: cli.Bool, Help: "do not ask for confirmation"}},
				Args:  []*cli.Arg{{Name: "role", N: cli.Optional, Help: "only this role (wan, lan, a zone's name, ha); default: every role"}},
				Run:   runRename},
			{Name: "assign", Root: cli.RootYes, Help: "put a role on a NIC, by interface name",
				Flags: append([]*cli.Flag{{Names: []string{"--mac"}, Dest: "mac", Kind: cli.String, Metavar: "MAC", Help: "name the NIC by its MAC instead of its interface name"}}, cli.EditFlags()...),
				Args:  []*cli.Arg{{Name: "role", N: cli.One, Help: "wan, lan, a zone's name, or ha"}, {Name: "nic", N: cli.Optional, Help: "the interface name (omit with --mac)"}},
				Run:   func(c *cli.Ctx, a *cli.Args) int { c.AskKeep = true; return runAssign(c, a) }},
			{Name: "add", Root: cli.RootYes, Help: "put a free NIC into a new LAN zone",
				Flags: append([]*cli.Flag{
					{Names: []string{"--mac"}, Dest: "mac", Kind: cli.String, Metavar: "MAC", Help: "name the NIC by its MAC instead of its interface name"},
					{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "CIDR", Help: "the box's address in the zone, e.g. 10.30.0.1/24"},
					{Names: []string{"--domain"}, Dest: "domain", Kind: cli.String, Metavar: "D", Help: "the zone's DNS domain"},
					{Names: []string{"--no-dhcp"}, Dest: "no-dhcp", Kind: cli.Bool, Help: "no DHCP server in this zone"},
					{Names: []string{"--no-dns"}, Dest: "no-dns", Kind: cli.Bool, Help: "no DNS resolver in this zone"},
					{Names: []string{"--range"}, Dest: "range", Kind: cli.String, Metavar: "A-B", Help: "the DHCP range (default .100-.199 of a /24)"},
				}, cli.EditFlags()...),
				Args: []*cli.Arg{{Name: "zone", N: cli.One, Help: "the new zone's name"}, {Name: "nic", N: cli.Optional, Help: "the interface name (omit with --mac)"}},
				Run:  func(c *cli.Ctx, a *cli.Args) int { c.AskKeep = true; return runAdd(c, a) }},
			{Name: "rm", Root: cli.RootYes, Help: "release a LAN zone's NIC (removes the zone)",
				Flags: cli.EditFlags(),
				Args:  []*cli.Arg{{Name: "zone", N: cli.One, Help: "the zone's name"}},
				Run:   func(c *cli.Ctx, a *cli.Args) int { c.AskKeep = true; return runRm(c, a) }},
		},
	}
}

// nic is one device under /sys/class/net.
type nic struct{ name, mac, state string }

func systemNICs(c *cli.Ctx) []nic {
	ents, _ := os.ReadDir(c.RP("/sys/class/net"))
	var out []nic
	for _, e := range ents {
		if virtual.MatchString(e.Name()) {
			continue
		}
		b, err := os.ReadFile(c.RP("/sys/class/net/" + e.Name() + "/address"))
		if err != nil {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(string(b)))
		if !macRE.MatchString(mac) {
			continue
		}
		st := "UNKNOWN"
		if o, err := os.ReadFile(c.RP("/sys/class/net/" + e.Name() + "/operstate")); err == nil {
			switch s := strings.TrimSpace(string(o)); s {
			case "up":
				st = "UP"
			case "down":
				st = "DOWN"
			}
		}
		out = append(out, nic{e.Name(), mac, st})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// role is a place in the configuration that names a NIC by MAC.
type role struct {
	label  string      // wan, lan, the zone's name, ha
	name   string      // the configured interface name
	holder *config.Map // the mapping that has `match`
}

func (r role) mac() string {
	m := ctlnet.MapAt(r.holder, "match")
	if m == nil {
		return ""
	}
	v, _ := m.Get("mac")
	return strings.ToLower(ctlnet.Str(v))
}

func get(m *config.Map, k string) any { v, _ := m.Get(k); return v }

// rolesOf finds every role that has a match mapping: wan, each lan zone, ha.interface (R-CLI-108).
func rolesOf(cfg *config.Map) []role {
	var out []role
	add := func(label string, h *config.Map) {
		if h == nil || ctlnet.MapAt(h, "match") == nil {
			return
		}
		out = append(out, role{label: label, name: ctlnet.Str(get(h, "name")), holder: h})
	}
	add("wan", ctlnet.MapAt(cfg, "wan"))
	switch l := get(cfg, "lan").(type) {
	case *config.Map:
		add("lan", l)
	case []any:
		for i, e := range l {
			z, _ := e.(*config.Map)
			if z == nil {
				continue
			}
			label := ctlnet.Str(get(z, "name"))
			if label == "" {
				label = fmt.Sprintf("lan%d", i)
			}
			add(label, z)
		}
	}
	if ha := ctlnet.MapAt(cfg, "ha"); ha != nil {
		add("ha", ctlnet.MapAt(ha, "interface"))
	}
	for _, kind := range []string{"uplinks", "interfaces"} { // R-MWAN-1, R-NET-17 (R-CLI-117): an uplink's NIC and a plain interface's are held too
		l, _ := get(cfg, kind).([]any)
		for _, e := range l {
			if z, _ := e.(*config.Map); z != nil {
				add(map[string]string{"uplinks": "uplink", "interfaces": "interface"}[kind], z)
			}
		}
	}
	return out
}

func loadRoles(c *cli.Ctx, a *cli.Args) []role {
	cfg, err := cli.LoadConfig(c.ConfigPath(a))
	if err != nil {
		return nil // no configuration yet: every NIC is free
	}
	return rolesOf(cfg)
}

// R-CLI-108: one line per NIC, `ip -br link` style: name, state, MAC, then the role or `free`. A role whose MAC is on no NIC of this box is shown as MISSING.
func runList(c *cli.Ctx, a *cli.Args) int {
	roles := loadRoles(c, a)
	byMAC := map[string]role{}
	for _, r := range roles {
		byMAC[r.mac()] = r
	}
	seen := map[string]bool{}
	var rows [][]string
	for _, n := range systemNICs(c) {
		seen[n.mac] = true
		desc := "free"
		if r, ok := byMAC[n.mac]; ok {
			desc = r.label
			if r.name != "" && r.name != n.name {
				desc += " (renamed to " + r.name + ")"
			}
		}
		rows = append(rows, []string{n.name, n.state, n.mac, desc})
	}
	for _, r := range roles {
		if m := r.mac(); m != "" && !seen[m] {
			n := r.name
			if n == "" {
				n = "-"
			}
			rows = append(rows, []string{n, "MISSING", m, r.label + ": no NIC of this box has this MAC (dmzctl iface assign " + r.label + " <NIC>)"})
		}
	}
	for _, r := range rows {
		fmt.Fprintf(c.Stdout, "%-12s %-8s %s  %s\n", r[0], r[1], r[2], r[3])
	}
	return 0
}

// R-CLI-109: `iface assign ROLE NIC` sets the role's match MAC to the NIC's, read from the system. --mac names the NIC by MAC instead. A NIC another role holds is
// refused; a name that is no NIC lists the free ones by name. The edit goes through the change cycle (diff, validation, rollback window).
func runAssign(c *cli.Ctx, a *cli.Args) int { return assign(c, a, false) }

// assignUsage is the command that puts role on nic, in the form the admin used: `iface assign ROLE NIC` or `ifconfig adopt NIC ROLE` (Q-WEB-13 2A).
func assignUsage(adopt bool, role, nic string) string {
	if adopt {
		return "dmzctl ifconfig adopt " + nic + " " + role
	}
	return "dmzctl iface assign " + role + " " + nic
}

func assign(c *cli.Ctx, a *cli.Args, adopt bool) int {
	want := a.Str("role")
	name, given, rc := nicArg(c, a, "assign", want)
	if rc >= 0 {
		return rc
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) {
		roles := rolesOf(cfg)
		var target *role
		var labels []string
		for i := range roles {
			labels = append(labels, roles[i].label)
			if roles[i].label == want {
				target = &roles[i]
			}
		}
		if target == nil {
			// R-CLI-109: the role comes first (the NIC, for `ifconfig adopt`). A NIC name in its place is the common slip: say the right order, with the
			// role that NIC holds.
			order := "the role comes first"
			if adopt {
				order = "the NIC comes first"
			}
			for _, n := range systemNICs(c) {
				if n.name != want {
					continue
				}
				for _, r := range roles {
					if r.mac() == n.mac {
						return "", cli.Errorf("%q is a NIC, and %s: %s (%s holds it already, so that changes nothing)", want, order, assignUsage(adopt, r.label, n.name), r.label)
					}
				}
				return "", cli.Errorf("%q is a NIC, and %s: %s (roles with a NIC: %s)", want, order, assignUsage(adopt, "ROLE", n.name), strings.Join(labels, ", "))
			}
			return "", cli.Errorf("no role %q in the configuration (usage: %s; roles with a NIC: %s)", want, assignUsage(adopt, "ROLE", "NIC"), strings.Join(labels, ", "))
		}
		pick, err := pickNIC(c, roles, name, given)
		if err != nil {
			return "", err
		}
		for _, r := range roles {
			if r.mac() == pick.mac && r.label != want {
				return "", cli.Errorf("%s is the %s NIC already: assign %s to another NIC first", pick.name, r.label, r.label)
			}
		}
		if target.mac() == pick.mac {
			return "", nil // nothing to change
		}
		ctlnet.MapAt(target.holder, "match").Set("mac", pick.mac)
		ctlnet.MapAt(target.holder, "match").Delete("name") // a device name placeholder is replaced, never kept beside the MAC (Q-WEB-13, report-137)
		return fmt.Sprintf("%s now on %s (%s)", want, pick.name, pick.mac), nil
	})
}

func held(roles []role, mac string) bool {
	for _, r := range roles {
		if r.mac() == mac {
			return true
		}
	}
	return false
}

func orMAC(name, mac string) string {
	if name != "" {
		return name
	}
	return mac
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// pickNIC finds the NIC by name or by MAC. Not found: the refusal lists the NIC names no role holds, never a MAC (R-CLI-109).
func pickNIC(c *cli.Ctx, roles []role, name, mac string) (*nic, error) {
	nics := systemNICs(c)
	for i := range nics {
		if (name != "" && nics[i].name == name) || (mac != "" && nics[i].mac == mac) {
			return &nics[i], nil
		}
	}
	var free []string
	for _, n := range nics {
		if !held(roles, n.mac) {
			free = append(free, n.name)
		}
	}
	return nil, cli.Errorf("%s: no such NIC on this box. NICs no role holds yet: %s", orMAC(name, mac), orNone(free))
}

// nicArg validates the NIC given as a name or --mac, shared by assign and add.
func nicArg(c *cli.Ctx, a *cli.Args, verb, role string) (name, mac string, rc int) {
	name, mac = a.Str("nic"), strings.ToLower(a.Str("mac"))
	switch {
	case name != "" && mac != "":
		return "", "", c.Failf("give the NIC's name or --mac, not both")
	case name == "" && mac == "":
		return "", "", c.Failf("say which NIC: dmzctl iface %s %s <interface name>", verb, role)
	case mac != "" && !macRE.MatchString(strings.ReplaceAll(mac, "-", ":")):
		return "", "", c.Failf("--mac %s is not a MAC address", a.Str("mac"))
	}
	return name, strings.ReplaceAll(mac, "-", ":"), -1
}

// R-CLI-110: `iface add ZONE NIC --address CIDR` puts a free NIC into a new LAN zone, with the code of `change zone add` (R-CLI-94). The role is
// always a new LAN zone: wan exists already and ha has its own command.
func runAdd(c *cli.Ctx, a *cli.Args) int {
	zone := a.Str("zone")
	switch zone {
	case "wan", "ha", "lan":
		return c.Failf("%q is not a name for a new zone: wan and ha are roles that exist or are made by their own commands (dmzctl iface assign, dmzctl ha add)", zone)
	}
	name, given, rc := nicArg(c, a, "add", zone)
	if rc >= 0 {
		return rc
	}
	pfx, err := netip.ParsePrefix(a.Str("address"))
	if a.Str("address") == "" || err != nil || !pfx.Addr().Is4() {
		return c.Failf("--address CIDR is needed, an IPv4 address with its prefix (10.30.0.1/24)")
	}
	if a.Bool("no-dhcp") && a.Str("range") != "" {
		return c.Failf("--range and --no-dhcp together make no sense")
	}
	rng := ""
	if !a.Bool("no-dhcp") {
		if rng, err = change.DHCPRange(pfx, a.Str("range")); err != nil {
			return c.Fail(err)
		}
	}
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) {
		roles := rolesOf(cfg)
		pick, err := pickNIC(c, roles, name, given)
		if err != nil {
			return "", err
		}
		for _, r := range roles {
			if r.mac() == pick.mac {
				return "", cli.Errorf("%s is the %s NIC already: iface add takes a free NIC (iface rm %s releases it, iface assign moves a role)", pick.name, r.label, r.label)
			}
		}
		return change.AppendZone(cfg, change.ZoneOpts{Name: zone, Prefix: pfx, Domain: a.Str("domain"), Range: rng, NoDNS: a.Bool("no-dns"),
			Place: func(_, nz *config.Map) (string, error) {
				change.SetMatch(nz, pick.mac)
				return fmt.Sprintf("zone %s on %s (%s)", zone, pick.name, pick.mac), nil
			}})
	})
}

// refKeys are the keys under which a string is the name of a zone or interface.
var refKeys = map[string]bool{"zone": true, "zones": true, "from": true, "to": true, "interface": true, "interfaces": true, "link": true, "parent": true,
	"lan": true, "dev": true, "device": true, "iface": true, "ifname": true, "on": true}

// references lists where the configuration outside the holder mapping still names the zone (its zone name or interface name): R-CLI-111.
func references(cfg *config.Map, holder *config.Map, names ...string) []string {
	is := func(v any) bool {
		s, ok := v.(string)
		if !ok {
			return false
		}
		for _, n := range names {
			if n != "" && s == n {
				return true
			}
		}
		return false
	}
	var out []string
	var walk func(path, key string, v any)
	walk = func(path, key string, v any) {
		switch x := v.(type) {
		case *config.Map:
			if x == holder {
				return
			}
			for _, k := range x.Keys() {
				ks, _ := k.(string)
				sub := get(x, ks)
				p := ks
				if path != "" {
					p = path + "." + ks
				}
				if is(ks) && (key == "zones" || key == "vip") { // ha.vip.zones.<name>
					out = append(out, p)
				}
				walk(p, ks, sub)
			}
		case []any:
			for i, e := range x {
				walk(fmt.Sprintf("%s[%d]", path, i), key, e)
			}
		default:
			if refKeys[key] && is(v) {
				out = append(out, path)
			}
		}
	}
	walk("", "", cfg)
	return out
}

// R-CLI-111: `iface rm ZONE` releases the zone's NIC by removing the zone, and refuses while something else still names it. wan and ha are never released.
func runRm(c *cli.Ctx, a *cli.Args) int {
	want := a.Str("zone")
	return cli.EditNode(c, a, func(cfg *config.Map) (string, error) {
		roles := rolesOf(cfg)
		var target *role
		var labels []string
		for i := range roles {
			if roles[i].label != "wan" && roles[i].label != "ha" {
				labels = append(labels, roles[i].label)
			}
			if roles[i].label == want {
				target = &roles[i]
			}
		}
		switch {
		case want == "wan" || want == "ha":
			return "", cli.Errorf("the %s role is not released here: the box needs it. Move it to another NIC with `dmzctl iface assign %s <NIC>`", want, want)
		case target == nil:
			return "", cli.Errorf("no zone %q with a NIC in the configuration (zones: %s)", want, orNone(labels))
		}
		list, _ := get(cfg, "lan").([]any)
		if len(list) < 2 {
			return "", cli.Errorf("%s is the only LAN zone: the box needs one. Move it to another NIC with `dmzctl iface assign %s <NIC>`", want, want)
		}
		if refs := references(cfg, target.holder, want, target.name); len(refs) > 0 {
			sort.Strings(refs)
			return "", cli.Errorf("%s is still named by:\n  %s\nremove those first (dmzctl edit), then run iface rm again", want, strings.Join(refs, "\n  "))
		}
		var keep []any
		for _, e := range list {
			if e != any(target.holder) {
				keep = append(keep, e)
			}
		}
		cfg.Set("lan", keep)
		return fmt.Sprintf("zone %s removed, its NIC is free", want), nil
	})
}
