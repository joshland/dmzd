// SPDX-License-Identifier: GPL-2.0-only

// Package opnsense converts an OPNsense config.xml backup into a dmzd gateway.yml (schema v2, Q-CFG-5) and a report (docs/dev/design/opnsense-migrator.md, Q-MIG-2).
//
// It is read-only and offline. What maps exactly is written; everything else is listed in the report (R-MIG-4). Secrets are never copied (R-MIG-2).
package opnsense

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	dd "git.ashbyte.com/Firewallers/dmzd/internal/ddns"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// MgmtOptions is `--mgmt-vlan ID=ADDRESS/PREFIX` (R-MIG-27): the VLAN on the LAN NIC that carries the management address, and that address.
type MgmtOptions struct {
	VLAN int
	Addr string
}

// Options are what the export cannot say.
type Options struct {
	// MACs maps an OPNsense interface device (ix0, vtnet1) or "ha0" to its MAC on the new host (R-MIG-3).
	MACs map[string]string
	// Names maps an OPNsense device (ix0, vtnet1, a VLAN device ix0_vlan20) to the name it gets on the new host (R-MIG-13, Q-MIG-4); a device without an entry
	// gets its role name (the zone's interface: lan0, wan0; a VLAN link <parent>v<tag>), and a NIC without a role keeps the device name.
	Names map[string]string
	// NICs maps a role to the NIC of the new host that takes it (`--nic ens18=wan` is wan -> ens18): wan, ha, lan (the first LAN zone), a zone's name, or a *Sense
	// device; the migrator writes `match: {name: <nic>}` for the device that carries the role, which `host takeover` and `config import` bind to
	// the NIC's MAC (Q-WEB-13). No MAC is typed (owner, 2026-12-22: "I don't ever want to type in a mac").
	NICs map[string]string
	// Mgmt keeps the box's management address on a VLAN of the LAN NIC (report-180): the takeover moves the admin's session onto it (R-APPLY-66).
	// Nil: none.
	Mgmt *MgmtOptions
	// StrictDevices refuses a Names or MACs entry for a device the export does not have (R-MIG-13): set by the command line, whose flags name
	// one export; tests and callers that pass one map for several exports leave it off.
	StrictDevices bool
	// HA is what the export cannot say about a pair (R-MIG-14, Q-WEB-5): the shared addresses, the node's role and the link between the nodes, dedicated NIC or a
	// VLAN on the LAN NIC. Nil leaves the HA section to the export's CARP addresses (R-MIG-8); with CARP addresses present it replaces only the link and what it sets.
	HA *HAOptions
	// Node is "a" or "b" for an HA pair; empty derives it from the CARP advskew (0 is the primary).
	Node string
	// Source names the input in the report.
	Source string
	// Page is set by the import page (R-WEB-38): the report then points at the page's interface step, not at the CLI's --mac.
	Page bool
	// ImportSecrets is `dmzctl migrate opnsense --import-secrets` (R-MIG-2 exception, Q-WEB-4): the secrets the export carries and the config names as a
	// `*_file` key are returned in Result.Secrets for the caller to write straight into their files. Off (the default, and always in the browser), no
	// secret is read at all.
	ImportSecrets bool
}

// HAOptions are the admin's answers for the HA section (R-MIG-14). Empty strings keep the export's value or the default.
type HAOptions struct {
	Role     string            // "primary" or "secondary"
	WANVIP   string            // the shared WAN address, CIDR
	LANVIP   string            // the shared LAN address, CIDR
	ZoneVIPs map[string]string // the shared address of each LAN zone after the first, by zone name (ha.vip.zones, R-HA-19)
	LinkVLAN int               // 0: a dedicated NIC (LinkMAC); 1 to 4094: this VLAN id on the LAN NIC (ha.link.kind vlan)
	LinkMAC  string            // the dedicated NIC's MAC; empty is a placeholder the admin fills in (R-MIG-3)
	OwnAddr  string            // this node's address on the link, CIDR (default 192.168.255.1/30 primary, .2/30 secondary)
	PeerAddr string            // the peer's address on the link
	VRID     int               // 1 to 255; 0 keeps the export's or leaves it out
}

// Secret is one secret value read from the export, for a `*_file` key of the converted config. It is never printed: String, GoString and every
// fmt verb show only the path, and it is in no JSON.
type Secret struct {
	Key  string // the secretfiles.Table pattern of the key
	Path string // the path the config names for it
	val  []byte
}

// Value is the secret, for the one caller that writes it into its file.
func (s Secret) Value() []byte { return s.val }

func (s Secret) String() string             { return "secret for " + s.Path + " (value hidden)" }
func (s Secret) GoString() string           { return s.String() }
func (s Secret) Format(f fmt.State, _ rune) { fmt.Fprint(f, s.String()) }

// Result is the migration.
type Result struct {
	YAML     string
	Report   Report
	Overview Overview
	// Secrets is filled only when Options.ImportSecrets is set (R-MIG-2 exception). The values are in no other output.
	Secrets []Secret `json:"-"`
	// Rules is the fate of each enabled filter rule, in the export's order (MVC rules, then the legacy list): what `dmzctl migrate check`
	// compares by id (R-FW-59).
	Rules []RuleFate `json:"-"`
}

// RuleFate is what the migration did with one enabled filter rule.
type RuleFate struct {
	Fate string // rule (written), disabled (written with enabled: false), preset (lan_to_wan: allow), not migrated
	ID   string // the rule's id in firewall.rules (rule, disabled)
	Why  string // the reason (disabled, not migrated)
	// Self is the id of the rule to self written for a zone's "pass any" (Q-MIG-6 A): on *Sense its any held the firewall itself.
	Self string
}

// MACPlaceholder is written where a MAC is missing (R-MIG-3): it fails validation, so the file cannot be applied by accident.
func MACPlaceholder(dev string) string { return "FILL-IN-MAC-OF-" + dev }

type iface struct {
	key, dev, descr string
	addr            netip.Prefix // IPv4 with prefix, invalid when none
	dhcp            bool
	v6              netip.Prefix
	gateway         string
}

type conv struct {
	ruleFates []RuleFate // R-FW-59
	root      *Node
	opt       Options
	rep       Report
	aliases   map[string]*Node
	ifNames   map[string]string       // *Sense interface key -> dmzd interface name (R-FW-59)
	ifStatics map[string]netip.Prefix // *Sense interface key -> its static IPv4 address
	ifV6      map[string]bool         // dmzd zone name -> it has an IPv6 network
	ifaces    []*iface
	byKey     map[string]*iface
	vlans     map[string]vlan // by vlanif name
	links     []any
	named     map[string]string // device -> its name on the new host (nameFor)
	linked    map[string]bool
	macUsed   map[string]bool
	nicOf     map[string]string // *Sense device -> the new host's NIC that carries it (Options.NICs, resolved)
	nicErr    error
	lanNets   []netip.Prefix
	loopbacks []*iface        // Q-NET-12: lo1 and the like with a routable address, written as dummy interfaces
	wanOwn    map[string]bool // WAN addresses a port forward may name (this node's, or the shared ones under HA)
	haOn      bool
	consumed  map[*Node]bool // filter rules already expressed in gateway.yml
	zones     []zoneNet      // the LAN zones written, for the route checks (routes.go)
	// routeNets are the destinations of the routes written (R-MIG-10): a port forward may target one (R-MIG-6).
	routeNets []netip.Prefix
	// R-MIG-23: networks behind a router on a zone, from the outbound NAT sources, by zone name in the order first written
	remote        map[string][]netip.Prefix
	remoteOrder   []string
	remoteBGPZone string
	remoteVPN     []netip.Prefix
	// what the overview shows beside the file (R-WEB-37): the static routes with their fate, the HE tunnels, and the WAN's IPv4 gateway
	routeRows []OvRoute
	tunnels   []OvTunnel
	wanGW     string
	secrets   []Secret // R-MIG-2 exception: only with Options.ImportSecrets
}

type vlan struct {
	parent string
	tag    int
}

var nameRE = regexp.MustCompile(`[^a-z0-9]+`)

// ifnameRE is the validator's interface name (internal/validate reIfname).
var ifnameRE = regexp.MustCompile(`\A[a-z][a-z0-9_-]{0,14}\z`)

// Convert reads the export and produces gateway.yml text and the report.
func Convert(data []byte, opt Options) (*Result, error) {
	root, err := parseTree(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("not a readable XML file: %w", err)
	}
	if root.Name != "opnsense" && root.Name != "pfsense" {
		return nil, fmt.Errorf("not an OPNsense or pfSense config.xml (root element <%s>, want <opnsense> or <pfsense>)", root.Name)
	}
	c := &conv{root: root, opt: opt, byKey: map[string]*iface{}, vlans: map[string]vlan{}, linked: map[string]bool{}, macUsed: map[string]bool{}, named: map[string]string{}, consumed: map[*Node]bool{}}
	c.rep.Source = opt.Source
	c.rep.Product = map[bool]string{true: "pfSense", false: "OPNsense"}[root.Name == "pfsense"]
	doc := c.build()
	if c.nicErr != nil {
		return nil, c.nicErr
	}
	if err := c.unknownDevices(); opt.StrictDevices && err != nil {
		return nil, err
	}
	text := "# Generated by dmzctl migrate opnsense from " + opt.Source + ". Read migration-report.md before applying.\n" + pyyaml.Dump(doc)
	if parsed, err := config.Parse([]byte(text)); err != nil {
		c.rep.Errors = []string{err.Error()}
	} else {
		c.rep.Errors = validate.Validate(parsed)
	}
	return &Result{YAML: text, Report: c.rep, Overview: overviewOf(c), Secrets: c.secrets, Rules: c.ruleFates}, nil
}

// setLinks puts links as the `links` key of out: replaces it when there, else inserts it at index at.
func setLinks(out pyyaml.Map, links []any, at int) pyyaml.Map {
	for i := range out {
		if out[i].K == "links" {
			out[i].V = links
			return out
		}
	}
	return append(out[:at], append(pyyaml.Map{{K: "links", V: links}}, out[at:]...)...)
}

// unknownDevices is R-MIG-13 and R-MIG-3: a name or a MAC given for a device the export does not have is refused, with the devices it has. Without
// this a flag written the other way round (`--name ens18=wan`: the new host's NIC on the left) changed nothing and said nothing.
func (c *conv) unknownDevices() error {
	have := map[string]bool{"ha0": true}
	for _, i := range c.ifaces {
		have[i.dev] = true
	}
	for d, v := range c.vlans {
		have[d], have[v.parent] = true, true
	}
	for d := range c.named {
		have[d] = true
	}
	for d := range c.macUsed {
		have[d] = true
	}
	var bad []string
	host := ""
	for _, f := range []struct {
		flag string
		m    map[string]string
	}{{"name", c.opt.Names}, {"mac", c.opt.MACs}} {
		for _, d := range slices.Sorted(maps.Keys(f.m)) {
			if !have[d] {
				if host == "" {
					host = d
				}
				bad = append(bad, fmt.Sprintf("--%s %s=%s", f.flag, d, f.m[d]))
			}
		}
	}
	if len(bad) == 0 {
		return nil
	}
	delete(have, "ha0")
	devs := slices.Sorted(maps.Keys(have))
	return fmt.Errorf("%s: not a device of this export (it has %s). To say which of this host's NICs takes which role, use --nic: --nic %s=wan --nic <nic>=lan --nic <nic>=ha",
		strings.Join(bad, ", "), strings.Join(devs, ", "), host)
}

// matchFor is how the file finds a device's NIC on the new host: by the NIC's name when the admin said which NIC carries it (--nic), else by MAC.
func (c *conv) matchFor(dev string) pyyaml.Map {
	if n := c.nicOf[dev]; n != "" {
		c.macUsed[dev] = true
		return pyyaml.M("name", n)
	}
	return pyyaml.M("mac", c.macFor(dev))
}

// resolveNICs turns Options.NICs (new host NIC -> role) into *Sense device -> NIC. A role on a VLAN is its parent's port. It refuses an unknown
// role (listing the roles), a role given two NICs, and one NIC given roles on two different ports.
func (c *conv) resolveNICs() (map[string]string, error) {
	if len(c.opt.NICs) == 0 {
		return nil, nil
	}
	roles := map[string]string{"ha": "ha0", "ha0": "ha0"} // role word -> device
	var names []string
	add := func(role, dev string) {
		role = strings.ToLower(role)
		if role == "" {
			return
		}
		if _, ok := roles[role]; !ok {
			names = append(names, role)
		}
		roles[role] = dev
	}
	firstLAN := true
	for _, i := range c.ifaces {
		dev := i.dev
		if v, ok := c.vlans[dev]; ok {
			dev = v.parent
		}
		switch {
		case i.key == "wan":
			add("wan", dev)
			add("wan0", dev)
		case c.isLAN(i):
			if firstLAN {
				add("lan", dev)
				firstLAN = false
			}
			add(zoneName(i), dev)
			add(i.key, dev)
		default:
			continue
		}
		add(i.dev, dev)
		add(dev, dev)
	}
	out := map[string]string{}
	for _, role := range slices.Sorted(maps.Keys(c.opt.NICs)) {
		nic := c.opt.NICs[role]
		role = strings.ToLower(role)
		dev, ok := roles[role]
		if !ok {
			return nil, fmt.Errorf("--nic %s=%s: no role %q in this export; the roles are wan, lan, ha and %s", nic, role, role, strings.Join(slices.DeleteFunc(slices.Clone(names), func(r string) bool { return r == "wan" || r == "lan" }), ", "))
		}
		if prev, ok := out[dev]; ok && prev != nic {
			return nil, fmt.Errorf("--nic %s=%s and --nic %s: the export carries both roles on one port (%s, VLANs on a trunk): give them the same NIC", nic, role, prev, dev)
		}
		for d, n := range out {
			if n == nic && d != dev {
				return nil, fmt.Errorf("--nic %s=%s: %s already carries %s, a different port in the export; one NIC is one port", nic, role, nic, d)
			}
		}
		out[dev] = nic
	}
	return out, nil
}

func (c *conv) macFor(dev string) string {
	c.macUsed[dev] = true
	if m := c.opt.MACs[dev]; m != "" {
		return strings.ToLower(m)
	}
	if c.opt.Page {
		c.rep.add(Review, "mac", "no MAC for %s: written as `%s`; choose its interface in step 2 (Interfaces) of this page, or edit the file (R-MIG-3)", dev, MACPlaceholder(dev))
	} else {
		c.rep.add(Review, "mac", "no NIC for %s: written as `%s`; say which of this host's NICs takes its role, `--nic <NIC>=<role>` (`ip -br link` lists the NICs; the roles are wan, lan, ha and the zones' names), and run the command again (R-MIG-26)", dev, MACPlaceholder(dev))
	}
	return MACPlaceholder(dev)
}

func (c *conv) build() pyyaml.Map {
	r := c.root
	c.readAliases()
	c.readInterfaces()
	c.nicOf, c.nicErr = c.resolveNICs()
	out := pyyaml.M("schema_version", 2)
	host := r.Str("system/hostname")
	if host != "" {
		out = append(out, pyyaml.KV{K: "hostname", V: host})
		c.rep.add(Mapped, "system", "hostname `%s`", host)
	}
	linksAt := len(out)
	wan, wanIf := c.wan()
	var lans []pyyaml.Map
	var lanIfs []*iface
	for _, i := range c.ifaces {
		if i == wanIf || !c.isLAN(i) {
			continue
		}
		lans = append(lans, c.lan(i, len(lans) == 0))
		lanIfs = append(lanIfs, i)
	}
	for _, i := range lanIfs {
		c.zones = append(c.zones, zoneOf(i))
	}
	if len(c.links) > 0 {
		out = append(out[:linksAt], append(pyyaml.Map{{K: "links", V: c.links}}, out[linksAt:]...)...)
	}
	if wanIf != nil {
		c.tunnel(&wan, wanIf, lans, lanIfs)
		out = append(out, pyyaml.KV{K: "wan", V: wan})
	} else {
		c.rep.add(Review, "wan", "no interface named wan in the export: add the `wan` section by hand")
	}
	switch len(lans) {
	case 0:
		c.rep.add(Review, "lan", "no LAN interface with a static IPv4 address found: add the `lan` section by hand")
	case 1:
		out = append(out, pyyaml.KV{K: "lan", V: lans[0]})
	default:
		l := make([]any, len(lans))
		for i := range lans {
			l[i] = lans[i]
		}
		out = append(out, pyyaml.KV{K: "lan", V: l})
	}
	for _, i := range lanIfs {
		c.lanNets = append(c.lanNets, i.addr.Masked())
	}
	c.wanOwn = map[string]bool{}
	if wanIf != nil && wanIf.addr.IsValid() {
		c.wanOwn[wanIf.addr.Addr().String()] = true
	}
	if ha := c.ha(wanIf, lanIfs); ha != nil {
		out = append(out, pyyaml.KV{K: "ha", V: ha})
		if len(c.links) > 0 { // the HA link may be a VLAN link declared by the HA section itself (R-MIG-14)
			out = setLinks(out, c.links, linksAt)
		}
	}
	mgmt := c.mgmt()
	if mgmt != nil {
		out = setLinks(out, c.links, linksAt)
	}
	if rts := c.routes(wanIf); len(rts) > 0 {
		out = append(out, pyyaml.KV{K: "routes", V: rts})
	}
	if len(c.loopbacks) > 0 || mgmt != nil { // Q-NET-12: each loopback as a dummy interface (R-NET-17); R-MIG-27: the management VLAN
		var l []any
		if mgmt != nil {
			l = append(l, mgmt)
		}
		for _, i := range c.loopbacks {
			l = append(l, pyyaml.M("name", i.dev, "kind", "dummy", "addresses", []any{i.addr.String()}))
		}
		out = append(out, pyyaml.KV{K: "interfaces", V: l})
	}
	if rt := c.bgp(); rt != nil { // R-RTG-9
		out = append(out, pyyaml.KV{K: "routing", V: rt})
	}
	c.ifNames, c.ifStatics, c.ifV6 = ifaceNames(wanIf, wan, lanIfs, lans) // R-FW-59
	c.remoteBGPZone, c.remoteVPN = c.bgpZone(), c.vpnNets()               // R-MIG-23
	out = append(out, pyyaml.KV{K: "firewall", V: c.firewall(wanIf, lanIfs, lans)})
	out = c.withRemote(out, lans, lanIfs)
	if d := c.dns(); d != nil {
		out = append(out, pyyaml.KV{K: "dns", V: d})
	}
	c.dynDNSRows()
	c.unmappedSections()
	return out
}

// tunnelDev is a device that is no NIC: loopback, a gif or gre tunnel, WireGuard (wg0 on OPNsense, tun_wg0 on pfSense) or OpenVPN (ovpnc1, ovpns1, tun_ovpn).
func tunnelDev(dev string) bool {
	for _, p := range []string{"lo", "gif", "gre", "wg", "ovpn", "tun", "ipsec", "enc"} {
		if strings.HasPrefix(dev, p) {
			return true
		}
	}
	return false
}

func (c *conv) isLAN(i *iface) bool {
	if !i.addr.IsValid() || tunnelDev(i.dev) {
		if strings.HasPrefix(i.dev, "lo") && i.addr.IsValid() && !i.addr.Addr().IsLoopback() { // report-166, Q-NET-12: lo1 with a routable address
			if !slices.Contains(c.loopbacks, i) {
				c.loopbacks = append(c.loopbacks, i)
				c.rep.add(Mapped, "interface "+i.key, "`%s` (%s) %s: a dummy interface `%s` in `interfaces` (Q-NET-12); in a pair each node has its own: "+
					"give the other node its loopback address", i.dev, i.descr, i.addr, i.dev)
			}
		} else if i.key != "lan" && i.key != "wan" && !strings.HasPrefix(i.dev, "lo") && i.dev != "" && i.addr.IsValid() {
			c.rep.add(Unmapped, "interface "+i.key, "`%s` (%s) is a tunnel or virtual interface with an address: not a LAN zone", i.dev, i.descr)
		} else if i.key != "wan" && !strings.HasPrefix(i.dev, "lo") && i.dev != "" {
			c.rep.add(Unmapped, "interface "+i.key, "`%s` has no static IPv4 address: not migrated as a LAN zone", i.dev)
		}
		return false
	}
	return true
}

func (c *conv) readInterfaces() {
	for _, v := range c.root.At("vlans").Children("vlan") {
		tag, _ := strconv.Atoi(v.Str("tag"))
		c.vlans[v.Str("vlanif")] = vlan{parent: v.Str("if"), tag: tag}
	}
	for _, n := range c.root.At("interfaces").Kids {
		i := &iface{key: n.Name, dev: n.Str("if"), descr: n.Str("descr"), gateway: n.Str("gateway")}
		switch ip := n.Str("ipaddr"); {
		case ip == "dhcp":
			i.dhcp = true
		case ip != "":
			if a, err := netip.ParseAddr(ip); err == nil && a.Is4() {
				bits, _ := strconv.Atoi(n.Str("subnet"))
				i.addr = netip.PrefixFrom(a, bits)
			}
		}
		if ip6 := n.Str("ipaddrv6"); ip6 != "" && ip6 != "dhcp6" && ip6 != "track6" && ip6 != "slaac" {
			if a, err := netip.ParseAddr(ip6); err == nil {
				bits, _ := strconv.Atoi(n.Str("subnetv6"))
				i.v6 = netip.PrefixFrom(a, bits)
			}
		}
		if n.Str("virtual") == "1" && n.Name == "lo0" {
			continue
		}
		c.ifaces = append(c.ifaces, i)
		c.byKey[i.key] = i
	}
}

// linkFor declares what the interface sits on and returns the keys to put in a wan/lan mapping: either {link: x} or {match, name}.
func (c *conv) linkFor(i *iface, name string) pyyaml.Map {
	if v, ok := c.vlans[i.dev]; ok {
		c.declare(v.parent)
		if !c.linked[i.dev] {
			c.linked[i.dev] = true
			c.links = append(c.links, pyyaml.M("name", c.nameFor(i.dev), "kind", "vlan", "parent", c.nameFor(v.parent), "id", v.tag))
		}
		return c.linkRef(i.dev, name)
	}
	if c.hasVLANChild(i.dev) {
		c.declare(i.dev)
		return c.linkRef(i.dev, name)
	}
	return pyyaml.M("match", c.matchFor(i.dev), "name", name)
}

func (c *conv) hasVLANChild(dev string) bool {
	for _, v := range c.vlans {
		if v.parent == dev {
			return true
		}
	}
	return false
}

func (c *conv) declare(dev string) {
	if c.linked[dev] {
		return
	}
	c.linked[dev] = true
	c.links = append(c.links, pyyaml.M("name", c.nameFor(dev), "kind", "ethernet", "match", c.matchFor(dev)))
}

// linkRef is the {link, name} pair of an interface that sits on a declared link; when the link already has the interface's name, the link alone names it
// (the validator refuses the same name twice, and the WAN already does it this way).
func (c *conv) linkRef(dev, name string) pyyaml.Map {
	ln := c.nameFor(dev)
	if ln == name {
		return pyyaml.M("link", ln)
	}
	return pyyaml.M("link", ln, "name", name)
}

// nameFor is R-MIG-13 (Q-MIG-4): the Linux name of a device the config declares as a link. The admin's choice (Options.Names) wins when it is a valid
// interface name; else the role name: the zone interface that sits on the device (wan0, lan0, a described LAN), a VLAN link as <parent>v<tag>; a
// device with no role keeps its own name. No two devices share a name: the second falls back to its device name. The first answer is remembered.
func (c *conv) nameFor(dev string) string {
	if n, ok := c.named[dev]; ok {
		return n
	}
	pick := func() string {
		if n := c.opt.Names[dev]; n != "" {
			if ifnameRE.MatchString(n) && !reserved[n] {
				return n
			}
			c.rep.add(Review, "interface name", "the name `%s` chosen for %s is not a valid interface name (a letter, then letters, digits, - or _, at most 15 characters, not a reserved word): %s keeps a default name", n, dev, dev)
		}
		for _, i := range c.ifaces {
			if i.dev != dev {
				continue
			}
			if i.key == "wan" {
				return "wan0"
			}
			return zoneName(i)
		}
		if v, ok := c.vlans[dev]; ok {
			return linkName(c.nameFor(v.parent) + "v" + strconv.Itoa(v.tag))
		}
		// report-180, R-MIG-26: a trunk (a port that carries VLANs and no role of its own) given a NIC with --nic keeps that NIC's kernel name, so
		// the takeover renames nothing: renaming a NIC takes it down, and every VLAN on it with it, the management session's included
		if nic := c.nicOf[dev]; nic != "" && c.hasVLANChild(dev) && ifnameRE.MatchString(nic) && !reserved[nic] {
			return nic
		}
		return linkName(dev)
	}
	n := pick()
	for _, other := range c.named {
		if other == n {
			n = linkName(dev)
			break
		}
	}
	c.named[dev] = n
	if n != dev {
		c.rep.add(Mapped, "interface name", "%s is `%s` on this host (Q-MIG-4); rename it in step 2 of the import page or in `links`", dev, n)
	}
	return n
}

var reserved = map[string]bool{"lan": true, "wan": true, "local": true, "any": true, "self": true, "ha": true, "all": true}

// zoneName is the zone name of an interface: its description when that is a usable name, else its key; a reserved word gets a 0 (lan -> lan0).
func zoneName(i *iface) string {
	n := strings.Trim(nameRE.ReplaceAllString(strings.ToLower(i.descr), "-"), "-")
	if n == "" || len(n) > 12 {
		n = nameRE.ReplaceAllString(strings.ToLower(i.key), "")
	}
	if n != "" && n[0] >= '0' && n[0] <= '9' { // a zone name starts with a letter (pfSense descriptions such as 10GbFiber and 44net)
		n = "z" + n
	}
	if reserved[n] {
		n += "0"
	}
	return n
}

func (c *conv) wan() (pyyaml.Map, *iface) {
	w := c.byKey["wan"]
	if w == nil {
		return nil, nil
	}
	m := c.linkFor(w, "wan0")
	if len(m) > 0 && m[0].K == "link" {
		m = m[:1] // the interface is named by the link (the validator refuses `name` with `link`)
	}
	m = append(m, pyyaml.KV{K: "mode", V: "gateway"})
	switch {
	case w.dhcp:
		m = append(m, pyyaml.KV{K: "address", V: "dhcp"})
		c.rep.add(Mapped, "wan", "`%s` takes its address by DHCP", w.dev)
	case w.addr.IsValid():
		m = append(m, pyyaml.KV{K: "address", V: w.addr.String()})
		if gw := c.gatewayOf(w); gw != "" {
			m = append(m, pyyaml.KV{K: "gateway", V: gw})
			c.wanGW = gw
			c.rep.add(Mapped, "wan", "`%s` static %s via %s", w.dev, w.addr, gw)
		} else {
			c.rep.add(Review, "wan", "static WAN address %s but no IPv4 gateway found in the export: set `wan.gateway`", w.addr)
		}
	default:
		m = append(m, pyyaml.KV{K: "address", V: "dhcp"})
		c.rep.add(Review, "wan", "the WAN uses an address type dmzd has no migration for (PPPoE, DHCPv6 only, none): written as `dhcp`, check it")
	}
	var dns []any
	for _, d := range c.root.At("system").Children("dnsserver") {
		if a, err := netip.ParseAddr(d.Text); err == nil && a.Is4() {
			dns = append(dns, d.Text)
		}
	}
	if len(dns) > 0 {
		m = append(m, pyyaml.KV{K: "dns", V: dns})
		c.rep.add(Mapped, "wan", "%d upstream DNS server(s) from System > Settings > General", len(dns))
	}
	return m, w
}

// gatewayItems are the gateways of the export: OPNsense keeps them under <OPNsense><Gateways>, pfSense as root <gateways> (R-MIG-11).
func (c *conv) gatewayItems() []*Node {
	return append(c.root.At("OPNsense/Gateways").Children("gateway_item"), c.root.At("gateways").Children("gateway_item")...)
}

// linkName is a link's name in gateway.yml: pfSense names a VLAN device vtnet0.11, and the validator accepts no dot in an interface name (R-MIG-11).
func linkName(dev string) string { return strings.ReplaceAll(dev, ".", "v") }

// gatewayOf is the IPv4 gateway of the interface: the named gateway's address, else the interface's default gateway (R-MIG-5).
func (c *conv) gatewayOf(i *iface) string {
	items := c.gatewayItems()
	pick := func(match func(*Node) bool) string {
		for _, g := range items {
			if !g.Flag("disabled") && g.Str("ipprotocol") != "inet6" && match(g) {
				if a, err := netip.ParseAddr(g.Str("gateway")); err == nil && a.Is4() {
					return a.String()
				}
			}
		}
		return ""
	}
	if i.gateway != "" {
		if gw := pick(func(g *Node) bool { return g.Str("name") == i.gateway }); gw != "" {
			return gw
		}
		if a, err := netip.ParseAddr(i.gateway); err == nil && a.Is4() {
			return a.String()
		}
	}
	return pick(func(g *Node) bool { return g.Str("interface") == i.key && g.Str("defaultgw") == "1" })
}

func (c *conv) lan(i *iface, first bool) pyyaml.Map {
	m := c.linkFor(i, zoneName(i))
	m = append(m, pyyaml.KV{K: "address", V: i.addr.String()})
	if first {
		if d := c.root.Str("system/domain"); d != "" {
			m = append(m, pyyaml.KV{K: "domain", V: d})
			c.rep.add(Review, "lan", "domain `%s` is the system domain; set `lan.domain` per zone if they differ", d)
		}
	}
	c.rep.add(Mapped, "zone "+zoneName(i), "`%s` %s (OPNsense interface %s)", i.dev, i.addr, i.key)
	dh := c.dhcp(i)
	if dh != nil {
		m = append(m, pyyaml.KV{K: "dhcp", V: dh})
	} else {
		m = append(m, pyyaml.KV{K: "dhcp", V: pyyaml.M("enabled", false)}) // the schema's default is on
	}
	if tl := localOf(first, dh != nil); tl != nil { // Q-MIG-6 A
		m = append(m, pyyaml.KV{K: "to_local", V: tl})
	}
	m = append(m, pyyaml.KV{K: "dns", V: pyyaml.M("enabled", c.dnsEnabled())})
	if pfx := ipv6Prefix(i); pfx.IsValid() {
		ra := c.routerAdvert(i)
		m = append(m, pyyaml.KV{K: "ipv6", V: pyyaml.M("prefix", strings.ToLower(pfx.String()), "address", strings.ToLower(i.v6.String()), "ra", ra)})
		c.rep.add(Review, "lan "+i.key, "static IPv6 %s: written as the zone's prefix; IPv6 pinholes (firewall rules for IPv6) are not migrated", i.v6)
	} else if i.v6.IsValid() {
		c.rep.add(Unmapped, "lan "+i.key, "IPv6 address %s is not a /64 global prefix: not migrated", i.v6)
	}
	return m
}

// routerAdvert is `ipv6.ra` for a LAN zone with a /64 (R-MIG-12, R-MIG-4): OPNsense and pfSense keep the router-advertisement mode of an interface in
// dhcpdv6/<key>/ramode. Off ("disabled", or no entry) and "unmanaged" (SLAAC, no flags) have an exact meaning in dmzd; "managed", "assist" and
// "stateless_dhcp" set the managed/other flags or serve DHCPv6, which dmzd has not (R-V6-1): not migrated, `ra` stays off, and the report says so.
func (c *conv) routerAdvert(i *iface) bool {
	area := "lan " + i.key + " ra"
	switch mode := c.root.Str("dhcpdv6/" + i.key + "/ramode"); mode {
	case "", "disabled":
		c.rep.add(Mapped, area, "no router advertisements in the export: `ipv6.ra: false`")
		return false
	case "unmanaged":
		c.rep.add(Mapped, area, "router advertisements in mode unmanaged (SLAAC, no flags): `ipv6.ra: true`; dmzd also advertises this node as resolver (`ipv6.dns: auto`), set `ipv6.dns: false` for none")
		return true
	default:
		c.rep.add(Unmapped, area, "router advertisement mode `%s` sets the managed or other-configuration flags or serves DHCPv6, which dmzd does not (R-V6-1): not migrated, `ipv6.ra` is written false; set it if SLAAC clients should get a prefix", mode)
		return false
	}
}

// ipv6Prefix is the /64 global prefix a LAN zone is written with, invalid when the interface has none that dmzd maps.
func ipv6Prefix(i *iface) netip.Prefix {
	if i.v6.IsValid() && i.v6.Bits() == 64 && !i.v6.Addr().IsLinkLocalUnicast() {
		return i.v6.Masked()
	}
	return netip.Prefix{}
}

// R-MIG-9: DHCP ranges, static maps and reservations
func (c *conv) dhcp(i *iface) pyyaml.Map {
	prefix := i.addr.Masked()
	rng, resv, en := "", []any{}, false
	if d := c.root.At("dhcpd/" + i.key); d != nil && (d.On("enable") || d.Flag("enable")) {
		en = true
		rng = d.Str("range/from") + " - " + d.Str("range/to")
		for _, s := range d.Children("staticmap") {
			resv = append(resv, reservation(s.Str("hostname"), s.Str("mac"), s.Str("ipaddr")))
		}
		c.rep.add(Mapped, "dhcp "+i.key, "ISC DHCP range %s and %d static map(s)", rng, len(resv))
	} else if k := c.root.At("OPNsense/Kea/dhcp4"); k != nil && k.On("general/enabled") {
		for _, s := range k.At("subnets").Children("subnet4") {
			p, err := netip.ParsePrefix(s.Str("subnet"))
			if err != nil || p.Masked() != prefix {
				continue
			}
			en = true
			rng = strings.ReplaceAll(s.Str("pools"), "\n", "")
			for _, r := range k.At("reservations").Children("reservation") {
				if r.Str("subnet") == s.Attr["uuid"] {
					resv = append(resv, reservation(r.Str("hostname"), r.Str("hw_address"), r.Str("ip_address")))
				}
			}
			c.rep.add(Mapped, "dhcp "+i.key, "Kea subnet %s: pool %s and %d reservation(s)", p, rng, len(resv))
		}
	}
	if !en || strings.TrimSpace(rng) == "-" || rng == "" {
		return nil
	}
	resv = c.cleanReservations(i, resv)
	if strings.Contains(rng, ",") || strings.Count(rng, "-") != 1 {
		c.rep.add(Unmapped, "dhcp "+i.key, "pool `%s` is not a single first-last range: not migrated", rng)
		return nil
	}
	if lo, hi, ok := strings.Cut(rng, "-"); ok { // the validator refuses a range that holds the box's own address
		a, e1 := netip.ParseAddr(strings.TrimSpace(lo))
		b, e2 := netip.ParseAddr(strings.TrimSpace(hi))
		if e1 == nil && e2 == nil && a.Compare(i.addr.Addr()) <= 0 && i.addr.Addr().Compare(b) <= 0 {
			c.rep.add(Unmapped, "dhcp "+i.key, "the pool %s holds the interface's own address %s: DHCP not migrated for this zone (shrink the pool and add `dhcp` by hand)", rng, i.addr.Addr())
			return nil
		}
	}
	m := pyyaml.M("enabled", true, "range", rng)
	if len(resv) > 0 {
		m = append(m, pyyaml.KV{K: "reservations", V: resv})
	}
	return m
}

var hostnameRE = regexp.MustCompile(`\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\z`)

// cleanReservations makes the static maps pass the validator, and reports what it had to change: host names are lower case; a name that is still not a host
// name, or is already used by an earlier map, is left out of its reservation; a map whose address or MAC repeats an earlier one, is outside the zone's
// network, is the network, broadcast or gateway address is not migrated (R-MIG-11).
func (c *conv) cleanReservations(i *iface, in []any) []any {
	var out []any
	ips, macs, hosts := map[string]bool{}, map[string]bool{}, map[string]bool{}
	for _, e := range in {
		r := e.(pyyaml.Map)
		var host, mac, ip string
		for _, kv := range r {
			switch kv.K {
			case "hostname":
				host, _ = kv.V.(string)
			case "mac":
				mac, _ = kv.V.(string)
			case "ip":
				ip, _ = kv.V.(string)
			}
		}
		a, err := netip.ParseAddr(ip)
		switch {
		case err != nil || !i.addr.Masked().Contains(a) || a == i.addr.Addr() || a == i.addr.Masked().Addr() || !a.Is4():
			c.rep.add(Unmapped, "dhcp "+i.key, "static map %s (%s): the address is not a host address of %s: not migrated", host, ip, i.addr)
			continue
		case ips[ip] || macs[mac]:
			c.rep.add(Unmapped, "dhcp "+i.key, "static map %s (%s, %s): the address or the MAC repeats an earlier map: not migrated", host, ip, mac)
			continue
		}
		ips[ip], macs[mac] = true, true
		if host != "" {
			lh := strings.ToLower(host)
			switch {
			case !hostnameRE.MatchString(lh):
				c.rep.add(Review, "dhcp "+i.key, "static map %s (%s): `%s` is not a valid host name: written without one", ip, mac, host)
				lh = ""
			case hosts[lh]:
				c.rep.add(Review, "dhcp "+i.key, "static map %s (%s): the host name `%s` is used by an earlier map: written without one", ip, mac, lh)
				lh = ""
			}
			hosts[lh] = hosts[lh] || lh != ""
			if lh != host {
				r = reservation(lh, mac, ip)
			}
		}
		out = append(out, r)
	}
	return out
}

func reservation(host, mac, ip string) pyyaml.Map {
	m := pyyaml.Map{}
	if host != "" {
		m = append(m, pyyaml.KV{K: "hostname", V: host})
	}
	return append(m, pyyaml.KV{K: "mac", V: strings.ToLower(mac)}, pyyaml.KV{K: "ip", V: ip})
}

// tunnel maps a gif interface (the Hurricane Electric 6in4 tunnel) onto wan.ipv6 (R-MIG-7). The broker's tunnel id and login are read from the dynamic DNS
// account of the export (R-MIG-12); the password is never read, never copied (R-MIG-2). Every gif is recorded for the overview with what became of it.
func (c *conv) tunnel(wan *pyyaml.Map, w *iface, lans []pyyaml.Map, lanIfs []*iface) {
	done := false
	for _, g := range c.root.At("gifs").Children("gif") {
		if len(g.Kids) == 0 {
			continue // the export keeps an empty element where none is configured
		}
		cl, sv, bits, srv := g.Str("tunnel-local-addr"), g.Str("tunnel-remote-addr"), g.Str("tunnel-remote-net"), g.Str("remote-addr")
		ot := OvTunnel{Dev: g.Str("gifif"), Descr: g.Str("descr"), ServerV4: srv, ClientV6: strings.ToLower(cl), ServerV6: strings.ToLower(sv)}
		if bits != "" && cl != "" {
			ot.ClientV6 += "/" + bits
		}
		for _, i := range c.ifaces {
			if i.dev == ot.Dev && ot.Dev != "" {
				ot.Key = i.key
			}
		}
		for _, gw := range c.gatewayItems() {
			if ot.Key != "" && gw.Str("interface") == ot.Key {
				ot.Gateway = gw.Str("name")
			}
		}
		area := "gif " + ot.Dev
		switch {
		case g.Str("if") != "wan" && g.Str("if") != w.key:
			ot.Why = "the tunnel is not on the WAN: not migrated"
			c.rep.add(Unmapped, area, "tunnel is not on the WAN: not migrated")
		case cl == "" || sv == "" || srv == "" || bits == "":
			ot.Why = "the tunnel lacks an address: not migrated"
			c.rep.add(Unmapped, area, "the tunnel lacks an address: not migrated")
		case done:
			ot.Why = "dmzd has one tunnel: only the first is migrated"
			c.rep.add(Unmapped, area, "dmzd has one 6in4 tunnel; only the first gif is migrated")
		}
		if ot.Why != "" {
			c.tunnels = append(c.tunnels, ot)
			continue
		}
		done = true
		ot.Mapped = true
		t := pyyaml.M("type", "he", "server_ipv4", srv, "client_ipv6", strings.ToLower(cl)+"/"+bits, "server_ipv6", strings.ToLower(sv))
		if w.dhcp {
			// A DHCP WAN needs the broker told the new address (R-HE-6): `update` with the tunnel id and the login of the broker account, and the password file.
			id, user, pass, why := c.heAccount()
			var tid any = "FILL-IN-HE-TUNNEL-ID"
			if id > 0 {
				tid = id
				ot.TunnelID, ot.Username = id, user
				c.rep.add(Mapped, "wan ipv6 update", "tunnel id %d and login `%s` read from the HE.net Tunnelbroker dynamic DNS account of the export; its password is not copied (R-MIG-2)", id, user)
			} else {
				user = "FILL-IN-HE-USERNAME"
				c.rep.add(Review, "wan ipv6", "the WAN is DHCP, so the broker must learn its address: fill in `update.tunnel_id` and `update.username` (tunnelbroker.net); %s", why)
			}
			t = append(t, pyyaml.KV{K: "update", V: pyyaml.M("tunnel_id", tid, "username", user, "password_file", "/etc/dmz/he/update.secret")})
			switch {
			case c.opt.ImportSecrets && id > 0 && len(pass) > 0:
				c.secrets = append(c.secrets, Secret{Key: "wan.ipv6.tunnel.update.password_file", Path: "/etc/dmz/he/update.secret", val: pass})
				c.rep.add(Mapped, "wan ipv6 secret", "`--import-secrets`: the broker's update password goes straight to `/etc/dmz/he/update.secret` (mode 0600, R-SEC-41); it is not in this file or this report")
			case c.opt.ImportSecrets:
				c.rep.add(Review, "wan ipv6 secret", "`--import-secrets`: the broker's update password could not be read from the export (no single account, or an empty or unreadable password): set it with `dmzctl secret set /etc/dmz/he/update.secret`")
			default:
				c.rep.add(Review, "wan ipv6 secret", "the broker's update password is never copied: put it in `/etc/dmz/he/update.secret` (mode 0600, R-SEC-41) before the first update, with `dmzctl secret set /etc/dmz/he/update.secret` (or import with `--import-secrets`)")
			}
		} else {
			c.rep.add(Mapped, "wan ipv6", "the WAN address is static: no `update` block is needed, the broker keeps the client IPv4 address you registered (check it at tunnelbroker.net)")
		}
		*wan = append(*wan, pyyaml.KV{K: "ipv6", V: pyyaml.M("mode", "tunnel", "tunnel", t)})
		c.rep.add(Mapped, "wan ipv6", "6in4 tunnel %q (broker %s, server %s, client %s) from the gif interface", g.Str("descr"), srv, strings.ToLower(sv), ot.ClientV6)
		c.tunnels = append(c.tunnels, ot)
		c.routedPrefixes(ot, lanIfs)
	}
}

// routedPrefixes is what the export cannot say about the LAN /64s behind a 6in4 tunnel (R-MIG-12): the broker routes a /64 or /48 to the tunnel, the export
// holds no record of it, and dmzd cannot declare it (`tunnel.routed` is not built), so each LAN /64 is a thing to verify, never a `routed:` key.
func (c *conv) routedPrefixes(t OvTunnel, lanIfs []*iface) {
	client, err := netip.ParsePrefix(t.ClientV6)
	if err != nil {
		return
	}
	for _, i := range lanIfs {
		pfx := ipv6Prefix(i)
		if !pfx.IsValid() {
			continue
		}
		area := "lan " + i.key + " ipv6"
		c.rep.add(Review, area, "the LAN prefix %s is reachable from the Internet only if the broker routes it to the tunnel: verify it under Routed Prefixes at tunnelbroker.net (the export has no record of it, and dmzd cannot declare routed prefixes: `tunnel.routed` is not built)", pfx)
		if !samePrefix(pfx.Addr(), client.Addr(), 48) {
			c.rep.add(Review, area, "%s is not inside the /48 of the tunnel's client address %s: the export cannot tell whether it is a prefix routed to this tunnel; verify at tunnelbroker.net", pfx, client)
		}
	}
}

func samePrefix(a, b netip.Addr, bits int) bool {
	pa, e1 := a.Prefix(bits)
	pb, e2 := b.Prefix(bits)
	return e1 == nil && e2 == nil && pa == pb
}

// heAccount is the tunnel id and login of the Hurricane Electric broker as the export keeps them with the dynamic DNS accounts: the plugin account
// (OPNsense/DynDNS/accounts/account, service he-net-tunnel: `hostnames` is the tunnel id) and the legacy list (root dyndnses/dyndns, type he-net-tunnelbroker:
// `host` is the tunnel id). Only the id and `username` are read, never the password. The two lists may hold the same account; two different accounts are
// not guessed between: id is 0 and why says what to do.
func (c *conv) heAccount() (id int, user string, pass []byte, why string) {
	type acct struct {
		id   int
		user string
		pass string
	}
	var found []acct
	add := func(idText, u, pw string, b64 bool) {
		n, err := strconv.Atoi(strings.TrimSpace(idText))
		if err != nil || n <= 0 || strings.TrimSpace(u) == "" {
			return
		}
		a := acct{id: n, user: strings.TrimSpace(u)}
		if c.opt.ImportSecrets { // the password is touched only on request (R-MIG-2 exception)
			a.pass = strings.TrimSpace(pw)
			if b64 {
				if d, err := base64.StdEncoding.DecodeString(a.pass); err == nil {
					a.pass = string(d)
				} else {
					a.pass = ""
				}
			}
		}
		for i, f := range found {
			if f.id == a.id && f.user == a.user {
				if f.pass == "" {
					found[i].pass = a.pass
				}
				return
			}
		}
		found = append(found, a)
	}
	for _, a := range c.root.At("OPNsense/DynDNS/accounts").Children("account") {
		if strings.HasPrefix(a.Str("service"), "he-net") && a.On("enabled") {
			if h := strings.Fields(strings.ReplaceAll(a.Str("hostnames"), ",", " ")); len(h) > 0 {
				add(h[0], a.Str("username"), a.Str("password"), false)
			}
		}
	}
	for _, d := range c.root.At("dyndnses").Children("dyndns") {
		if strings.HasPrefix(d.Str("type"), "he-net-tunnel") && d.Flag("enable") {
			add(d.Str("host"), d.Str("username"), d.Str("password"), true)
		}
	}
	switch len(found) {
	case 1:
		return found[0].id, found[0].user, []byte(found[0].pass), ""
	case 0:
		return 0, "", nil, "the export holds no enabled HE.net Tunnelbroker account with a tunnel id and login (dynamic DNS), so they are not known here"
	}
	return 0, "", nil, "the export holds several HE.net Tunnelbroker accounts: not guessed between"
}

// dynDNSRows reports every enabled dynamic DNS entry other than the HE tunnel update (R-MIG-7 reads that one) as its own unmapped row: the
// service, the host names and the interface, so that `migrate check` lists each as BY HAND until dmzd's `ddns:` client for its provider is
// built (R-MIG-20, Q-DNS-11). Both lists are read: the plugin's accounts and the legacy `dyndnses`. No password is read.
func (c *conv) dynDNSRows() {
	used := map[string]int{} // provider -> entries seen: each OPNsense entry keeps its own key, so each gets its own secret file
	secretFile := func(prov string) string {
		used[prov]++
		if used[prov] == 1 {
			return "/etc/dmz/ddns/" + prov + ".secret"
		}
		return fmt.Sprintf("/etc/dmz/ddns/%s-%d.secret", prov, used[prov])
	}
	row := func(service, hosts, iface, descr, zone, ttl, server string) {
		if strings.HasPrefix(service, "he-net-tunnel") {
			return
		}
		h := strings.Join(strings.Fields(strings.ReplaceAll(hosts, ",", " ")), ", ")
		if h == "" {
			h = "(no host name)"
		}
		txt := fmt.Sprintf("%s: %s", service, h)
		if iface != "" {
			txt += " on " + iface
		}
		if descr != "" {
			txt += fmt.Sprintf(" (%q)", descr)
		}
		prov, opts := "", ""
		switch {
		case service == "aws" || strings.HasPrefix(service, "route53"): // R-DNS-25: built
			prov = "route53"
		case service == "cloudflare": // R-DNS-28: built
			prov = "cloudflare"
		default: // R-DNS-36: the families of R-DNS-32 to R-DNS-35
			if host, ok := dd.Dyndns2Servers[service]; ok {
				prov, opts = "dyndns2", "{server: "+host+"}"
			} else if p, ok := ddnsServiceProvider[service]; ok {
				prov = p
			}
		}
		if prov == "" {
			hint := ""
			if service == "custom" {
				hint = "; the `custom` provider takes the URL of the old entry (docs/admin/DDNS.md)"
			}
			c.rep.add(Unmapped, "dynamic dns", "%s: not migrated; dmzd does not keep this provider's names yet (docs/dev/design/ddns-providers.md), so keep updating this name another way after the cutover%s", txt, hint)
			return
		}
		spec, _ := dd.Lookup(prov)
		placeholders := false
		if spec != nil && opts == "" && len(spec.Options) > 0 { // options the export may not carry: placeholders to replace
			var kv []string
			for _, o := range spec.Options {
				if !o.Required {
					continue
				}
				v := strings.ToUpper(o.Key)
				if o.Placeholder != "" {
					v = o.Placeholder
				}
				if o.Key == "server" && server != "" {
					v = server
				} else {
					placeholders = true
				}
				kv = append(kv, o.Key+": "+v)
			}
			opts = "{" + strings.Join(kv, ", ") + "}"
		}
		// the zone and the TTL the export holds (the plugin's zone and ttl, the legacy list's zoneid and ttl), when dmzd's validation would take them; the credentials are never copied
		z := strings.TrimSpace(zone)
		if z != "" && !validate.DDNSZoneOK(prov, z) {
			z = ""
		}
		ttlText := ""
		if n, err := strconv.Atoi(strings.TrimSpace(ttl)); err == nil && validate.DDNSTTLOK(prov, n) && n != 300 {
			ttlText = ", ttl: " + strconv.Itoa(n)
		}
		sf := secretFile(prov)
		guess := false
		var es []string
		for _, n := range strings.Fields(strings.ReplaceAll(hosts, ",", " ")) {
			if spec != nil && spec.NameSuffix != "" && !strings.HasSuffix(strings.ToLower(n), spec.NameSuffix) {
				c.rep.add(Unmapped, "dynamic dns", "%s: %s: not migrated; %s keeps only names under %s", service, n, spec.Label, strings.TrimPrefix(spec.NameSuffix, "."))
				continue
			}
			extra := ""
			zn := z
			if zn == "" && spec != nil && spec.Zone == dd.ZoneRequired { // the registered domain, guessed from the name: the row says to check it
				if ls := strings.Split(strings.TrimPrefix(n, "*."), "."); len(ls) >= 2 {
					zn, guess = strings.Join(ls[len(ls)-2:], "."), true
				}
			}
			if zn != "" {
				extra += ", zone: " + zn
			}
			extra += ttlText
			if opts != "" {
				extra += ", options: " + opts
			}
			es = append(es, "{provider: "+prov+", name: "+n+extra+", secret_file: "+sf+"}")
		}
		if len(es) == 0 {
			return
		}
		switch {
		case prov == "route53":
			c.rep.add(Unmapped, "dynamic dns", "%s: not migrated automatically; dmzd keeps Route53 names: add `ddns: [%s]` (schema 2) and put this entry's key in it with `dmzctl secret set %s` (ACCESS_KEY_ID:SECRET_ACCESS_KEY: the entry's username and password in OPNsense; docs/admin/DDNS.md)", txt, strings.Join(es, ", "), sf)
		case prov == "cloudflare":
			c.rep.add(Unmapped, "dynamic dns", "%s: not migrated automatically; dmzd keeps Cloudflare names: add `ddns: [%s]` (schema 2) and put an API token (Zone:Read, DNS:Edit) in it with `dmzctl secret set %s` (docs/admin/DDNS.md)", txt, strings.Join(es, ", "), sf)
		default:
			note := ""
			if guess {
				note += "; check each zone: it is the registered domain of the name"
			}
			if placeholders {
				note += "; replace the upper-case words in options with the real values"
			}
			c.rep.add(Unmapped, "dynamic dns", "%s: not migrated automatically; dmzd keeps %s names: add `ddns: [%s]` (schema 2) and put %s in it with `dmzctl secret set %s` (docs/admin/DDNS.md)%s", txt, spec.Label, strings.Join(es, ", "), spec.Secret, sf, note)
		}
	}
	for _, a := range c.root.At("OPNsense/DynDNS/accounts").Children("account") {
		if a.On("enabled") {
			row(a.Str("service"), a.Str("hostnames"), a.Str("interface"), a.Str("description"), a.Str("zone"), a.Str("ttl"), a.Str("server")) // report-75: the plugin keeps the zone id too
		}
	}
	for _, d := range c.root.At("dyndnses").Children("dyndns") {
		if d.Flag("enable") {
			row(d.Str("type"), d.Str("host"), d.Str("interface"), d.Str("descr"), d.Str("zoneid"), d.Str("ttl"), d.Str("server"))
		}
	}
}

func (c *conv) unmappedSections() {
	skip := map[string]bool{"theme": true, "sysctl": true, "system": true, "interfaces": true, "dhcpd": true, "snmpd": true, "syslog": true, "ntpd": true, "widgets": true, "revision": true,
		"cert": true, "ca": true, "crl": true, "ppps": true, "gateways": true, "virtualip": true, "staticroutes": true, "vlans": true, "ifgroups": true, "laggs": true, "bridges": true,
		"hasync": true, "gres": true, "gifs": true, "rrddata": true, "wireless": true, "load_balancer": true, "nat": true, "filter": true, "dnsmasq": true, "aliases": true, "unbound": true, "OmsVN": true, "dhcpdv6": true, "dyndnses": true} // dyndnses: dynDNSRows reports each entry
	seen, full := map[string]int{}, map[string]int{}
	var order []string
	for _, k := range c.root.Kids {
		if k.Name == "OPNsense" || skip[k.Name] {
			continue
		}
		if seen[k.Name] == 0 {
			order = append(order, k.Name)
		}
		seen[k.Name]++
		if !emptyNode(k) {
			full[k.Name]++
		}
	}
	sort.Strings(order)
	for _, n := range order {
		if full[n] == 0 { // R-MIG-24: `<openvpn/>` is a section the box never used
			c.rep.add(Off, "section "+n, "empty in the export: nothing configured")
			continue
		}
		c.rep.add(Unmapped, "section "+n, "%d element(s): no dmzd equivalent", full[n])
	}
	byState := map[pluginState][]string{}
	handled := map[string]bool{"Firewall": true, "Gateways": true, "Kea": true, "unboundplus": true, "Interfaces": true, "trust": true, "quagga": true, "DynDNS": true} // quagga: bgp.go reports every item of it; DynDNS: dynDNSRows
	if ops := c.root.At("OPNsense"); ops != nil {                                                                                                                       // a pfSense export has no <OPNsense> section
		for _, k := range ops.Kids {
			if !handled[k.Name] {
				st := stateOf(k)
				byState[st] = append(byState[st], k.Name)
			}
		}
	}
	vpnNote := func(l []string) string { // the note only where a VPN is in the list
		for _, n := range l {
			switch strings.ToLower(n) {
			case "wireguard", "openvpn", "ipsec", "swanctl":
				return " (WireGuard, OpenVPN and IPsec have dmzd features, but no automatic mapping yet)"
			}
		}
		return ""
	}
	// R-MIG-24: what the box ran is work for the admin; what was off or never set up is not
	for _, s := range []struct {
		st    pluginState
		level Level
		text  string
	}{
		{pluginOn, Unmapped, "enabled in the export and not migrated: %s"},
		{pluginSet, Unmapped, "configured in the export and not migrated (whether each one ran is not recorded in a form the migrator reads): %s"},
		{pluginOff, Off, "disabled in the export: %s"},
		{pluginEmpty, Off, "nothing configured in the export: %s"},
	} {
		if l := byState[s.st]; len(l) > 0 {
			sort.Strings(l)
			note := ""
			if s.level == Unmapped {
				note = vpnNote(l)
			}
			c.rep.add(s.level, "plugins and services", s.text+note, strings.Join(l, ", "))
		}
	}
	for _, t := range []string{"laggs/lagg", "bridges/bridged", "gres/gre"} {
		n := 0
		for _, e := range c.root.At(strings.Split(t, "/")[0]).Children(strings.Split(t, "/")[1]) {
			if len(e.Kids) > 0 {
				n++
			}
		}
		if n > 0 {
			c.rep.add(Unmapped, t, "%d configured: not migrated (declare bonds and bridges under `links`)", n)
		}
	}
}

// ddnsServiceProvider maps the OPNsense DynDNS service ids that dmzd keeps on the common provider interface to the `ddns` provider (R-DNS-36); the
// dyndns2 ones are in ddns.Dyndns2Servers. Not here: `custom` (it needs the URL), the services whose API is not built.
var ddnsServiceProvider = map[string]string{
	"duckdns": "duckdns", "freedns": "freedns", "freemyip": "freemyip", "namecheap": "namecheap", "dnsexit2": "dnsexit2", "njalla": "njalla",
	"digitalocean": "digitalocean", "gandi": "gandi", "hetzner": "hetzner", "porkbun": "porkbun", "godaddy": "godaddy", "ionos-v4": "ionos",
	"netcup": "netcup", "domeneshop": "domeneshop", "hostinger": "hostinger", "dnsmadeeasy": "dnsmadeeasy", "nfsn": "nfsn", "dnspodcn": "dnspodcn",
	"azure": "azure", "powerdns": "powerdns", "rfc2136": "rfc2136",
}

// pluginState is what an OPNsense plugin section says about its use (R-MIG-24).
type pluginState int

const (
	pluginEmpty pluginState = iota // no value set anywhere in it
	pluginOff                      // its switch is off, or every entry of it is
	pluginOn                       // its switch is on, or an entry of it is
	pluginSet                      // values set, no switch the migrator reads
)

// stateOf reads a plugin section: its own switch (`enabled`, `enable`, `Enabled`, directly or under `general` or `settings`) decides; without one, the
// switches of its entries (on when any is on, off when all are off); without any switch, whether any value is set at all.
func stateOf(n *Node) pluginState {
	isSwitch := func(k *Node) bool {
		return len(k.Kids) == 0 && strings.EqualFold(strings.TrimSuffix(k.Name, "d"), "enable")
	}
	on := func(k *Node) bool { return strings.TrimSpace(k.Text) != "" && (&Node{Kids: []*Node{k}}).Flag(k.Name) }
	for _, parent := range []*Node{n, n.Child("general"), n.Child("settings")} {
		if parent == nil {
			continue
		}
		for _, k := range parent.Kids {
			if isSwitch(k) {
				if on(k) {
					return pluginOn
				}
				return pluginOff
			}
		}
	}
	seenSwitch, anyOn := false, false
	var walk func(*Node)
	walk = func(x *Node) {
		for _, k := range x.Kids {
			if isSwitch(k) {
				seenSwitch = true
				anyOn = anyOn || on(k)
			}
			walk(k)
		}
	}
	walk(n)
	switch {
	case anyOn:
		return pluginOn
	case seenSwitch:
		return pluginOff
	case emptyNode(n):
		return pluginEmpty
	}
	return pluginSet
}

// emptyNode is whether no element below n (n included) holds a value.
func emptyNode(n *Node) bool {
	if strings.TrimSpace(n.Text) != "" {
		return false
	}
	for _, k := range n.Kids {
		if !emptyNode(k) {
			return false
		}
	}
	return true
}
