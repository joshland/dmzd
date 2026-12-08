// SPDX-License-Identifier: GPL-2.0-only

package change

import (
	"fmt"
	"net/netip"
	"os"
	"regexp"
	"sort"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
)

var macRE = regexp.MustCompile(`^([0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$`)

// zoneSpec is `change zone add` (R-CLI-94): a new LAN zone on a NIC or a VLAN, as one edit through the change cycle.
func zoneSpec() *cli.Spec {
	str := func(name, dest, metavar, help string) *cli.Flag {
		return &cli.Flag{Names: []string{name}, Dest: dest, Kind: cli.String, Metavar: metavar, Help: help}
	}
	return &cli.Spec{Name: "zone", Help: "LAN zones", Subs: []*cli.Spec{{
		Name: "add", Root: cli.RootYes, Help: "add a LAN zone on a NIC or a VLAN",
		Desc: "dmzctl change zone add NAME --address CIDR (--nic MAC-or-IFNAME | --vlan ID --on LINK) [--domain D] [--no-dhcp] [--no-dns] [--range A-B]\n\n" +
			"Adds a LAN zone. --nic takes an interface name (its MAC is read from the system) or a MAC; a name that does not exist lists the NICs\n" +
			"dmzd.yml does not use yet. --vlan ID --on LINK puts the zone on a VLAN of the declared link LINK (the vlan link is added to links:).\n" +
			"DHCP serves .100 to .199 of the zone's /24 unless --range or --no-dhcp; DNS is on unless --no-dns.\n",
		Args: []*cli.Arg{{Name: "name", Help: "the zone's name"}},
		Flags: append([]*cli.Flag{
			str("--address", "address", "CIDR", "the box's address in the zone, e.g. 10.30.0.1/24"),
			str("--nic", "nic", "MAC-or-IFNAME", "the NIC of the zone: an interface name or a MAC"),
			{Names: []string{"--vlan"}, Dest: "vlan", Kind: cli.Int, Metavar: "ID", Help: "a VLAN id 1 to 4094 (with --on)"},
			str("--on", "on", "LINK", "the declared link the VLAN rides on"),
			str("--domain", "domain", "D", "the zone's DNS domain"),
			{Names: []string{"--no-dhcp"}, Dest: "no-dhcp", Kind: cli.Bool, Help: "no DHCP server in this zone"},
			{Names: []string{"--no-dns"}, Dest: "no-dns", Kind: cli.Bool, Help: "no DNS resolver in this zone"},
			str("--range", "range", "A-B", "the DHCP range (default .100-.199 of a /24)"),
		}, cli.EditFlags()...),
		Run: func(c *cli.Ctx, a *cli.Args) int { c.AskKeep = true; return runZoneAdd(c, a) },
	}}}
}

func runZoneAdd(c *cli.Ctx, a *cli.Args) int {
	name := a.Str("name")
	pfx, err := netip.ParsePrefix(a.Str("address"))
	if a.Str("address") == "" || err != nil || !pfx.Addr().Is4() {
		return c.Failf("--address CIDR is needed, an IPv4 address with its prefix (10.30.0.1/24)")
	}
	nic, on := a.Str("nic"), a.Str("on")
	vlan := a.Int("vlan")
	switch {
	case nic != "" && (a.Has("vlan") || on != ""):
		return c.Failf("give --nic, or --vlan ID with --on LINK, not both")
	case nic == "" && !(a.Has("vlan") && on != ""):
		return c.Failf("say where the zone is: --nic MAC-or-IFNAME, or --vlan ID --on LINK")
	case a.Has("vlan") && (vlan < 1 || vlan > 4094):
		return c.Failf("--vlan %d out of range 1-4094", vlan)
	case a.Bool("no-dhcp") && a.Str("range") != "":
		return c.Failf("--range and --no-dhcp together make no sense")
	}
	rng := ""
	if !a.Bool("no-dhcp") {
		if rng, err = DHCPRange(pfx, a.Str("range")); err != nil {
			return c.Fail(err)
		}
	}
	return cli.Edit(c, a, func(cfg *config.Map) (string, error) {
		return AppendZone(cfg, ZoneOpts{Name: name, Prefix: pfx, Domain: a.Str("domain"), Range: rng, NoDNS: a.Bool("no-dns"),
			Place: func(cfg *config.Map, nz *config.Map) (string, error) {
				if nic != "" {
					mac, err := resolveNIC(c, cfg, nic)
					if err != nil {
						return "", err
					}
					SetMatch(nz, mac)
					return fmt.Sprintf("zone %s on %s (%s)", name, nic, mac), nil
				}
				ln, err := ensureVlan(cfg, on, int64(vlan))
				if err != nil {
					return "", err
				}
				nz.Set("link", ln)
				return fmt.Sprintf("zone %s on VLAN %d of %s (%s)", name, vlan, on, ln), nil
			}})
	})
}

// SetMatch gives a zone or role mapping its `match: {mac}`.
func SetMatch(nz *config.Map, mac string) {
	m := config.NewMap()
	m.Set("mac", mac)
	nz.Set("match", m)
}

// ZoneOpts is a new LAN zone (R-CLI-94, R-CLI-110). Range is the DHCP range "A - B" from DHCPRange, empty for no DHCP; Place sets where the zone sits
// (its match or link) and returns the summary line.
type ZoneOpts struct {
	Name   string
	Prefix netip.Prefix
	Domain string
	Range  string
	NoDNS  bool
	Place  func(cfg, nz *config.Map) (string, error)
}

// AppendZone appends the zone to lan: (a single mapping becomes a list whose first entry is the existing zone), the one body of `change zone add` and
// `iface add`. It refuses HA and a name that exists.
func AppendZone(cfg *config.Map, o ZoneOpts) (string, error) {
	name := o.Name
	if ha := ctlnet.MapAt(cfg, "ha"); ha != nil {
		return "", cli.Errorf("HA is configured: a zone after the first needs its own virtual address (ha.vip.zones.%s, schema_version 2, R-HA-19). "+
			"Edit dmzd.yml for the pair and apply it with `dmzctl change FILE`", name)
	}
	zones, err := zonesOf(cfg)
	if err != nil {
		return "", err
	}
	for _, z := range zones {
		if zoneName(z) == name || ctlnet.Str(get(z, "name")) == name {
			return "", cli.Errorf("a zone named %s exists already", name)
		}
	}
	nz := config.NewMap()
	nz.Set("name", name)
	summary, err := o.Place(cfg, nz)
	if err != nil {
		return "", err
	}
	nz.Set("address", o.Prefix.String())
	if o.Domain != "" {
		nz.Set("domain", o.Domain)
	}
	dh := config.NewMap()
	if o.Range == "" {
		dh.Set("enabled", false)
	} else {
		dh.Set("enabled", true)
		dh.Set("range", o.Range)
	}
	nz.Set("dhcp", dh)
	dn := config.NewMap()
	dn.Set("enabled", !o.NoDNS)
	nz.Set("dns", dn)
	list := make([]any, 0, len(zones)+1)
	for _, z := range zones {
		list = append(list, z)
	}
	cfg.Set("lan", append(list, nz))
	return summary + " " + o.Prefix.String(), nil
}

func get(m *config.Map, k string) any { v, _ := m.Get(k); return v }

// zoneName is the name the validator gives a zone: its link, else its name, else lan0.
func zoneName(z *config.Map) string {
	if l := ctlnet.Str(get(z, "link")); l != "" {
		return l
	}
	if n := ctlnet.Str(get(z, "name")); n != "" {
		return n
	}
	return "lan0"
}

// zonesOf is the lan: of the document as a list of zones: the single mapping is a list of one (R-CLI-94).
func zonesOf(cfg *config.Map) ([]*config.Map, error) {
	switch l := get(cfg, "lan").(type) {
	case *config.Map:
		return []*config.Map{l}, nil
	case []any:
		var out []*config.Map
		for _, e := range l {
			m, ok := e.(*config.Map)
			if !ok {
				return nil, cli.Errorf("lan: an entry is not a mapping")
			}
			out = append(out, m)
		}
		return out, nil
	}
	return nil, cli.Errorf("dmzd.yml has no lan: section to add a zone to (run dmzctl setup first)")
}

// DHCPRange is the range "A - B" of the new zone: the one asked for, else .100 to .199 of the address's /24, only for a prefix of /24 or shorter.
func DHCPRange(p netip.Prefix, given string) (string, error) {
	if given != "" {
		lo, hi, ok := strings.Cut(given, "-")
		la, e1 := netip.ParseAddr(strings.TrimSpace(lo))
		ha, e2 := netip.ParseAddr(strings.TrimSpace(hi))
		if !ok || e1 != nil || e2 != nil || !p.Contains(la) || !p.Contains(ha) || ha.Less(la) {
			return "", cli.Errorf("--range %s: give two addresses of %s as A-B, the first not after the second", given, p.Masked())
		}
		return la.String() + " - " + ha.String(), nil
	}
	if p.Bits() > 24 {
		return "", cli.Errorf("a /%d network is too small for the default DHCP range .100-.199: give --range A-B or --no-dhcp", p.Bits())
	}
	b := p.Addr().As4()
	b[3] = 100
	lo := netip.AddrFrom4(b)
	b[3] = 199
	return lo.String() + " - " + netip.AddrFrom4(b).String(), nil
}

// ensureVlan adds the vlan link v<ID> on parent to links: (or finds it there) and returns its name.
func ensureVlan(cfg *config.Map, parent string, id int64) (string, error) {
	links, _ := get(cfg, "links").([]any)
	found := false
	var have []string
	for _, e := range links {
		if m, _ := e.(*config.Map); m != nil {
			have = append(have, ctlnet.Str(get(m, "name")))
			if ctlnet.Str(get(m, "name")) == parent {
				found = true
			}
		}
	}
	if !found {
		return "", cli.Errorf("--on %s: no such link in dmzd.yml (links: has %s)", parent, orNone(have))
	}
	vn := fmt.Sprintf("v%d", id)
	for _, e := range links {
		m, _ := e.(*config.Map)
		if m == nil || ctlnet.Str(get(m, "name")) != vn {
			continue
		}
		if ctlnet.Str(get(m, "parent")) == parent && get(m, "id") == id {
			return vn, nil
		}
		return "", cli.Errorf("a link named %s exists already and is not VLAN %d on %s", vn, id, parent)
	}
	nl := config.NewMap()
	nl.Set("name", vn)
	nl.Set("kind", "vlan")
	nl.Set("parent", parent)
	nl.Set("id", id)
	cfg.Set("links", append(links, nl))
	return vn, nil
}

func orNone(s []string) string {
	if len(s) == 0 {
		return "none"
	}
	return strings.Join(s, ", ")
}

// resolveNIC is the MAC of --nic: a MAC as given, or the address of the interface of that name under the scratch root. A name that does not
// exist lists the NICs dmzd.yml does not use yet with their MACs, so no MAC is typed by hand.
func resolveNIC(c *cli.Ctx, cfg *config.Map, nic string) (string, error) {
	if macRE.MatchString(nic) {
		return strings.ToLower(nic), nil
	}
	if b, err := os.ReadFile(c.RP("/sys/class/net/" + nic + "/address")); err == nil {
		mac := strings.ToLower(strings.TrimSpace(string(b)))
		if macRE.MatchString(mac) {
			return mac, nil
		}
	}
	free := freeNICs(c, cfg)
	if len(free) == 0 {
		return "", cli.Errorf("--nic %s: no such interface, and no NIC is left that dmzd.yml does not use", nic)
	}
	return "", cli.Errorf("--nic %s: no such interface. NICs dmzd.yml does not use yet:\n  %s", nic, strings.Join(free, "\n  "))
}

// freeNICs are "NAME  MAC" of the interfaces under /sys/class/net that are not loopback and whose MAC no match: in dmzd.yml names.
func freeNICs(c *cli.Ctx, cfg *config.Map) []string {
	used := map[string]bool{}
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case *config.Map:
			if m := ctlnet.MapAt(x, "match"); m != nil {
				used[strings.ToLower(ctlnet.Str(get(m, "mac")))] = true
			}
			for _, k := range x.Keys() {
				walk(get(x, k.(string)))
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	walk(cfg)
	ents, _ := os.ReadDir(c.RP("/sys/class/net"))
	var out []string
	for _, e := range ents {
		if e.Name() == "lo" {
			continue
		}
		b, err := os.ReadFile(c.RP("/sys/class/net/" + e.Name() + "/address"))
		if err != nil {
			continue
		}
		mac := strings.ToLower(strings.TrimSpace(string(b)))
		if macRE.MatchString(mac) && !used[mac] {
			out = append(out, e.Name()+"  "+mac)
		}
	}
	sort.Strings(out)
	return out
}
