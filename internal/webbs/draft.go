// SPDX-License-Identifier: GPL-2.0-only

// Package webbs is the web bootstrap of `dmzd-webbs` (Q-API-2): a browser form on the firewall box that drafts the first gateway.yml
// for a standalone node, a VIP pair or a shared-WAN pair, validates it with the core validator and installs it. It is a separate
// program: it imports the core packages as a library and changes none of them.
package webbs

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// The three shapes the form draws (the owner's list, 2026-11-16).
const (
	Standalone = "standalone"
	VIPHA      = "vip-ha"
	SharedHA   = "shared-ha"
)

// Paths the draft names. The files behind them are made by `dmzctl bootstrap` (the VRRP secret, the sync key), not by webbs.
const (
	AuthPassFile = "/etc/dmz/ha/vrrp.secret"
	SyncKeyFile  = "/etc/dmz/ha/sync.key"
)

// Form is what the admin enters for this node. For a pair the node's own addresses differ from the other node's; the shared
// addresses (vip.wan, vip.lan) are the same on both.
type Form struct {
	Topology   string // standalone, vip-ha or shared-ha
	Hostname   string
	WANName    string
	WANMAC     string
	WANAddress string // CIDR, or "dhcp" (shared-ha requires dhcp; vip-ha and standalone a CIDR)
	WANGateway string
	WANDNS     []string
	LANName    string
	LANMAC     string
	LANAddress string // this node's own CIDR
	DHCP       bool
	DHCPFrom   string
	DHCPTo     string
	LANDNS     bool
	// high availability (vip-ha and shared-ha)
	Role    string // primary or secondary
	HAMAC   string
	HAName  string
	HAAddr  string // this node's CIDR on the HA link
	HAPeer  string // the other node's address on the HA link (IPv4)
	VIPWAN  string // vip-ha: the shared WAN CIDR
	VIPLAN  string // the shared LAN gateway CIDR
	VRID    int    // 1 to 255, default 10
	PeerLAN string // shared-ha: the other node's own LAN address
	Witness string // shared-ha, optional: a third LAN host that breaks ties
	// Zones are more LAN zones (the list form of lan, docs/spec/config.md). The first LAN stays first.
	Zones []Zone
	// IPv6 (R-WEB-18). WANv6 is "", "slaac" or "static" (a pair takes none: the schema accepts only a 6in4 tunnel with ha). A LAN or zone
	// with IPv6 has a /64 prefix and this node's own address in it; a pair's shared gateway is VIPLAN6.
	WANv6        string
	WANv6Address string
	WANv6Gateway string
	LANv6        bool
	LANv6Prefix  string
	LANv6Address string
	VIPLAN6      string
	// Redundancy at the host level (R-WEB-15): a second NIC makes the WAN or the LAN an active-backup bond of two NICs; the LAN may
	// carry VLANs on one trunk (its own NIC, or the bond).
	WANMAC2 string // second NIC of the WAN bond; empty: no bond
	LANMAC2 string // second NIC of the LAN bond; empty: no bond
	LANVLAN int    // the primary LAN's VLAN id on the LAN trunk; 0: untagged
	// API adds the `api` service to lan_to_local (R-WEB-60, R-API-8) so the node can be managed from a workstation. The page leaves it off;
	// the installer dialog (R-WEB-60) turns it on.
	API bool
	// HAVLAN puts the HA link on a VLAN of the LAN trunk instead of a NIC of its own (R-WEB-60); HAMAC is then not used. The LAN
	// must carry VLANs too (LANVLAN set). 0: a dedicated NIC.
	HAVLAN int
}

// Zone is one more LAN zone. It sits on a physical NIC, found by its MAC, and is isolated by default: no internet, no
// access to the other zones, and only the services it is given on the box.
type Zone struct {
	Name     string
	MAC      string
	Address  string // CIDR of this zone
	DHCP     bool
	DHCPFrom string
	DHCPTo   string
	DNS      bool
	ToWAN    bool // the zone may reach the internet (default: no)
	VLAN     int  // a VLAN id on the LAN trunk instead of a NIC of its own (0: none)
	V6       bool // IPv6 in the zone
	V6Prefix string
	V6Addr   string
}

// Check reports what the form can see is wrong, before the core validator. The core validator still decides the rest.
func (f Form) Check() []string {
	var bad []string
	add := func(s string) { bad = append(bad, s) }
	switch f.Topology {
	case Standalone, VIPHA, SharedHA:
	default:
		add("topology is not standalone, vip-ha or shared-ha")
		return bad
	}
	if f.Hostname == "" {
		add("hostname is empty")
	}
	if f.WANName == "" || f.LANName == "" {
		add("interface names are empty")
	}
	if f.WANName == f.LANName {
		add("WAN and LAN names are the same")
	}
	if !validMAC(f.WANMAC) {
		add("WAN MAC is not a MAC address (aa:bb:cc:dd:ee:ff)")
	}
	if !validMAC(f.LANMAC) {
		add("LAN MAC is not a MAC address (aa:bb:cc:dd:ee:ff)")
	}
	if f.WANMAC != "" && strings.EqualFold(f.WANMAC, f.LANMAC) {
		add("WAN and LAN have the same MAC")
	}
	var wan netip.Prefix
	if f.Topology == SharedHA {
		if f.WANAddress != "dhcp" {
			add("a shared-WAN pair takes its WAN address from the ISP: set the WAN address to dhcp")
		}
	} else {
		switch {
		case f.WANAddress == "dhcp" && f.Topology == VIPHA:
			add("a VIP pair needs a static WAN address (its shared WAN address is a static one)")
		case f.WANAddress == "dhcp":
			// standalone on a DHCP WAN: the address and gateway come from the ISP
		default:
			p, err := netip.ParsePrefix(f.WANAddress)
			if err != nil {
				add("WAN address is neither dhcp nor a CIDR (203.0.113.2/29)")
			} else {
				wan = p
			}
			if ip := net.ParseIP(f.WANGateway); ip == nil {
				add("WAN gateway is not an IP address")
			}
		}
	}
	lan, err := netip.ParsePrefix(f.LANAddress)
	if err != nil {
		add("LAN address is not a CIDR (10.10.0.1/24)")
	}
	if f.DHCP && err == nil {
		a, errA := netip.ParseAddr(f.DHCPFrom)
		b, errB := netip.ParseAddr(f.DHCPTo)
		switch {
		case errA != nil || errB != nil:
			add("DHCP range needs two IP addresses")
		case !lan.Contains(a) || !lan.Contains(b):
			add("DHCP range is outside the LAN network")
		case a.Compare(b) > 0:
			add("DHCP range starts above its end")
		}
	}
	f.checkV6(add)
	if f.Topology != Standalone {
		f.checkHA(add, wan, lan, err == nil)
	}
	f.checkZones(add, wan, lan, err == nil)
	f.checkNICs(add)
	return bad
}

// checkZones: each extra zone has a name, a NIC of its own and a network that overlaps no other zone or the WAN.
// R-WEB-13: up to two extra zones, each on a NIC of its own
func (f Form) checkZones(add func(string), wan, lan netip.Prefix, lanOK bool) {
	nets := []netip.Prefix{}
	if lanOK {
		nets = append(nets, lan)
	}
	if wan.IsValid() {
		nets = append(nets, wan)
	}
	names := map[string]bool{f.WANName: true, f.LANName: true}
	for i, z := range f.Zones {
		n := i + 2
		switch {
		case z.Name == "":
			add(fmt.Sprintf("zone %d: the name is empty", n))
			continue
		case names[z.Name]:
			add(fmt.Sprintf("zone %d: the name %q is used already", n, z.Name))
		}
		names[z.Name] = true
		switch {
		case z.VLAN != 0 && z.MAC != "":
			add(fmt.Sprintf("zone %d (%s): choose a NIC or a VLAN, not both", n, z.Name))
		case z.VLAN != 0 && (z.VLAN < 1 || z.VLAN > 4094):
			add(fmt.Sprintf("zone %d (%s): VLAN id must be 1 to 4094", n, z.Name))
		case z.VLAN != 0 && f.LANVLAN == 0:
			add(fmt.Sprintf("zone %d (%s): a VLAN zone needs the LAN to carry VLANs too (give the LAN a VLAN id)", n, z.Name))
		case z.VLAN == 0 && !validMAC(z.MAC):
			add(fmt.Sprintf("zone %d (%s): its NIC is not chosen", n, z.Name))
		}
		p, err := netip.ParsePrefix(z.Address)
		if err != nil {
			add(fmt.Sprintf("zone %d (%s): address is not a CIDR", n, z.Name))
			continue
		}
		for _, o := range nets {
			if o.Overlaps(p) {
				add(fmt.Sprintf("zone %d (%s): its network overlaps another zone or the WAN", n, z.Name))
				break
			}
		}
		nets = append(nets, p)
		if z.DHCP {
			a, errA := netip.ParseAddr(z.DHCPFrom)
			b, errB := netip.ParseAddr(z.DHCPTo)
			switch {
			case errA != nil || errB != nil || !p.Contains(a) || !p.Contains(b) || a.Compare(b) > 0:
				add(fmt.Sprintf("zone %d (%s): DHCP range must be two addresses inside its network, in order", n, z.Name))
			}
		}
	}
}

// checkNICs: every interface the draft uses is a different NIC.
func (f Form) checkNICs(add func(string)) {
	seen := map[string]string{}
	use := func(role, mac string) {
		if mac == "" {
			return
		}
		mac = strings.ToLower(mac)
		if other, ok := seen[mac]; ok {
			add(fmt.Sprintf("%s and %s use the same NIC", other, role))
			return
		}
		seen[mac] = role
	}
	use("WAN", f.WANMAC)
	use("WAN bond", f.WANMAC2)
	use("LAN", f.LANMAC)
	use("LAN bond", f.LANMAC2)
	if f.Topology != Standalone && f.HAVLAN == 0 {
		use("the HA link", f.HAMAC)
	}
	for i, z := range f.Zones {
		use(fmt.Sprintf("zone %d", i+2), z.MAC)
	}
	for _, m := range []string{f.WANMAC2, f.LANMAC2} {
		if m != "" && !validMAC(m) {
			add("a bond's second NIC is not a MAC address (aa:bb:cc:dd:ee:ff)")
		}
	}
	if f.LANVLAN < 0 || f.LANVLAN > 4094 {
		add("the LAN's VLAN id must be 0 (untagged) or 1 to 4094")
	}
	ids := map[int]bool{}
	if f.LANVLAN > 0 {
		ids[f.LANVLAN] = true
	}
	if f.HAVLAN != 0 && f.Topology != Standalone {
		switch {
		case f.HAVLAN < 1 || f.HAVLAN > 4094:
			add("the HA link's VLAN id must be 1 to 4094")
		case f.LANVLAN == 0:
			add("a VLAN HA link needs the LAN to carry VLANs too (give the LAN a VLAN id)")
		case ids[f.HAVLAN]:
			add(fmt.Sprintf("the HA link's VLAN %d is used already", f.HAVLAN))
		}
		ids[f.HAVLAN] = true
	}
	for i, z := range f.Zones {
		if z.VLAN == 0 {
			continue
		}
		if ids[z.VLAN] {
			add(fmt.Sprintf("zone %d: VLAN %d is used already", i+2, z.VLAN))
		}
		ids[z.VLAN] = true
	}
}

func (f Form) checkHA(add func(string), wan, lan netip.Prefix, lanOK bool) {
	if f.Role != "primary" && f.Role != "secondary" {
		add("role is not primary or secondary")
	}
	if f.HAVLAN == 0 && !validMAC(f.HAMAC) {
		add("HA link MAC is not a MAC address (aa:bb:cc:dd:ee:ff)")
	}
	if f.HAVLAN == 0 && (strings.EqualFold(f.HAMAC, f.WANMAC) || strings.EqualFold(f.HAMAC, f.LANMAC)) {
		add("the HA link has the MAC of the WAN or the LAN")
	}
	own, errOwn := netip.ParsePrefix(f.HAAddr)
	peer, errPeer := netip.ParseAddr(f.HAPeer)
	switch {
	case errOwn != nil:
		add("HA link address is not a CIDR (192.168.255.1/30)")
	case errPeer != nil || !peer.Is4():
		add("peer is not this HA link's IPv4 address of the other node")
	case !own.Contains(peer) || peer == own.Addr():
		add("the peer is not another address of the HA link's network")
	}
	if f.VRID < 1 || f.VRID > 255 {
		add("VRRP id (vrid) must be 1 to 255")
	}
	if vipLAN, err := netip.ParsePrefix(f.VIPLAN); err != nil {
		add("shared LAN address (vip.lan) is not a CIDR (10.10.0.254/24)")
	} else if lanOK && !lan.Contains(vipLAN.Addr()) {
		add("shared LAN address is outside the LAN network")
	}
	switch f.Topology {
	case VIPHA:
		vw, err := netip.ParsePrefix(f.VIPWAN)
		switch {
		case err != nil:
			add("shared WAN address (vip.wan) is not a CIDR (203.0.113.3/29)")
		case wan.IsValid() && !wan.Contains(vw.Addr()):
			add("shared WAN address is outside the WAN network")
		}
	case SharedHA:
		if pl, err := netip.ParseAddr(f.PeerLAN); err != nil {
			add("the other node's LAN address (peer_lan) is not an IP address")
		} else if lanOK && !lan.Contains(pl) {
			add("the other node's LAN address is outside the LAN network")
		}
		if f.Witness != "" {
			if w, err := netip.ParseAddr(f.Witness); err != nil {
				add("witness is not an IP address")
			} else if lanOK && !lan.Contains(w) {
				add("witness is outside the LAN network")
			}
		}
	}
}

func validMAC(s string) bool {
	_, err := net.ParseMAC(s)
	return err == nil && len(s) == 17
}

// YAML is the gateway.yml of the form (schema 2, the shape of docs/install/QUICKSTART.md and reference/examples). It does not validate the
// form: Validate does.
func (f Form) YAML() ([]byte, error) {
	wan := map[string]any{
		"match":   map[string]any{"mac": f.WANMAC},
		"name":    f.WANName,
		"mode":    "gateway",
		"address": f.WANAddress,
	}
	if f.WANMAC2 != "" {
		wan = map[string]any{"link": f.WANName, "mode": "gateway", "address": f.WANAddress}
	}
	if f.WANAddress != "dhcp" {
		wan["gateway"] = f.WANGateway
	}
	if len(f.WANDNS) > 0 {
		wan["dns"] = f.WANDNS
	}
	switch f.WANv6 {
	case "slaac":
		wan["ipv6"] = map[string]any{"mode": "slaac"}
	case "static":
		wan["ipv6"] = map[string]any{"mode": "static", "address": f.WANv6Address, "gateway": f.WANv6Gateway}
	}
	lan := map[string]any{
		"match":   map[string]any{"mac": f.LANMAC},
		"name":    f.LANName,
		"mode":    "flat",
		"address": f.LANAddress,
	}
	if link := f.lanLink(); link != "" {
		delete(lan, "match")
		lan["link"] = link
	}
	// the DHCP block is written either way: the validator enables DHCP when it is absent
	if f.DHCP {
		lan["dhcp"] = map[string]any{"enabled": true, "range": f.DHCPFrom + " - " + f.DHCPTo}
	} else {
		lan["dhcp"] = map[string]any{"enabled": false}
	}
	lan["dns"] = map[string]any{"enabled": f.LANDNS}
	if f.LANv6 {
		lan["ipv6"] = v6Block(f.LANv6Prefix, f.LANv6Address)
	}
	var lanKey any = lan
	if len(f.Zones) > 0 {
		list := []any{lan}
		for _, z := range f.Zones {
			list = append(list, z.yaml())
		}
		lanKey = list
	}
	doc := map[string]any{
		"schema_version": 2,
		"hostname":       f.Hostname,
		"wan":            wan,
		"lan":            lanKey,
		"firewall": map[string]any{
			"lan_to_wan":   "allow",
			"wan_to_local": []string{"icmp"},
			"lan_to_local": []string{"ssh", "dhcp", "dns", "icmp"},
		},
	}
	if f.API {
		fw := doc["firewall"].(map[string]any)
		fw["lan_to_local"] = append(fw["lan_to_local"].([]string), "api")
	}
	if links := f.links(); len(links) > 0 {
		doc["links"] = links
	}
	if f.Topology != Standalone {
		doc["ha"] = f.haBlock()
	}
	return yaml.Marshal(doc)
}

// Names of the links the redundancy and the VLANs add. They are fixed, so a draft reads the same every time.
const (
	lanBondName  = "lanbond"
	lanTrunkName = "lantrunk"
)

// lanLink is the link the primary LAN sits on, or "" when it is a plain NIC.
func (f Form) lanLink() string {
	switch {
	case f.LANVLAN > 0:
		return vlanName(f.LANVLAN)
	case f.LANMAC2 != "":
		return lanBondName
	}
	return ""
}

// vlanName is the link name of a VLAN id.
func vlanName(id int) string { return fmt.Sprintf("v%d", id) }

// trunkName is the link the VLANs hang off: the LAN bond, or the LAN NIC itself.
func (f Form) trunkName() string {
	if f.LANMAC2 != "" {
		return lanBondName
	}
	return lanTrunkName
}

// links are the links the draft declares beyond the NICs: the bonds (active-backup, the primary is the first member) and the
// LAN trunk with its VLANs. A plain draft declares none.
func (f Form) links() []any {
	var out []any
	bond := func(name, mac1, mac2 string) {
		a, b := name+"-a", name+"-b"
		out = append(out,
			map[string]any{"name": name, "kind": "bond", "mode": "active-backup", "miimon": 100, "primary": a, "members": []string{a, b}},
			map[string]any{"name": a, "kind": "ethernet", "match": map[string]any{"mac": mac1}},
			map[string]any{"name": b, "kind": "ethernet", "match": map[string]any{"mac": mac2}},
		)
	}
	if f.WANMAC2 != "" {
		bond(f.WANName, f.WANMAC, f.WANMAC2)
	}
	if f.LANMAC2 != "" {
		bond(lanBondName, f.LANMAC, f.LANMAC2)
	}
	trunk := f.LANVLAN > 0
	if f.HAVLAN > 0 && f.Topology != Standalone {
		trunk = true
	}
	for _, z := range f.Zones {
		if z.VLAN > 0 {
			trunk = true
		}
	}
	if !trunk {
		return out
	}
	if f.LANMAC2 == "" {
		out = append(out, map[string]any{"name": lanTrunkName, "kind": "ethernet", "match": map[string]any{"mac": f.LANMAC}})
	}
	seen := map[int]bool{}
	addVLAN := func(id int) {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, map[string]any{"name": vlanName(id), "kind": "vlan", "parent": f.trunkName(), "id": id})
		}
	}
	addVLAN(f.LANVLAN)
	if f.Topology != Standalone {
		addVLAN(f.HAVLAN)
	}
	for _, z := range f.Zones {
		addVLAN(z.VLAN)
	}
	return out
}

// yaml is one extra zone: a flat zone on its NIC (or on a VLAN of the LAN trunk), its own DHCP and DNS if asked, and the internet only if asked.
func (z Zone) yaml() map[string]any {
	toWAN := "deny"
	if z.ToWAN {
		toWAN = "allow"
	}
	toLocal := []string{"icmp"}
	zone := map[string]any{
		"name":    z.Name,
		"match":   map[string]any{"mac": z.MAC},
		"mode":    "flat",
		"address": z.Address,
		"to_wan":  toWAN,
	}
	if z.VLAN > 0 {
		delete(zone, "match")
		zone["link"] = vlanName(z.VLAN)
	}
	if z.DHCP {
		zone["dhcp"] = map[string]any{"enabled": true, "range": z.DHCPFrom + " - " + z.DHCPTo}
		toLocal = append(toLocal, "dhcp")
	} else {
		zone["dhcp"] = map[string]any{"enabled": false}
	}
	zone["dns"] = map[string]any{"enabled": z.DNS}
	if z.V6 {
		zone["ipv6"] = v6Block(z.V6Prefix, z.V6Addr)
	}
	if z.DNS {
		toLocal = append(toLocal, "dns")
	}
	zone["to_local"] = toLocal
	return zone
}

func (f Form) haBlock() map[string]any {
	vrid := f.VRID
	if vrid == 0 {
		vrid = 10
	}
	ha := map[string]any{
		"enabled":        true,
		"role":           f.Role,
		"interface":      map[string]any{"match": map[string]any{"mac": f.HAMAC}, "name": f.HAName, "address": f.HAAddr},
		"peer":           f.HAPeer,
		"vrid":           vrid,
		"auth_pass_file": AuthPassFile,
		"sync_key_file":  SyncKeyFile,
	}
	if f.HAVLAN > 0 {
		ha["interface"] = map[string]any{"link": vlanName(f.HAVLAN), "address": f.HAAddr}
	}
	if n, ok := ha["interface"].(map[string]any)["name"]; ok && n == "" {
		ha["interface"].(map[string]any)["name"] = "ha0"
	}
	switch f.Topology {
	case VIPHA:
		vip := map[string]any{"wan": f.VIPWAN, "lan": f.VIPLAN}
		if f.LANv6 {
			vip["lan6"] = f.VIPLAN6
		}
		ha["vip"] = vip
		ha["preempt"] = true
	case SharedHA:
		vip := map[string]any{"lan": f.VIPLAN}
		if f.LANv6 {
			vip["lan6"] = f.VIPLAN6
		}
		ha["vip"] = vip
		ha["wan"] = map[string]any{"shared": true}
		ha["peer_lan"] = f.PeerLAN
		ha["takeback"] = map[string]any{"mode": "delay", "delay": 300}
		if f.Witness != "" {
			ha["witness"] = f.Witness
		}
	}
	return ha
}

// Validate runs the core validator on a gateway.yml. It returns the validator's messages (empty when the document is valid).
func Validate(b []byte) []string {
	doc, err := config.Parse(b)
	if err != nil {
		return []string{"invalid YAML: " + err.Error()}
	}
	if _, err := model.Resolve(doc); err != nil {
		var ce *model.ConfigError
		if errors.As(err, &ce) {
			return ce.Errors
		}
		return []string{err.Error()}
	}
	return nil
}

// Draft is the form's YAML after the form's own checks and the validator. Messages come back as text for the page.
// R-WEB-4, R-WEB-5: the standalone and the VIP pair drafts, schema 2
func Draft(f Form) ([]byte, []string, error) {
	if bad := f.Check(); len(bad) > 0 {
		return nil, bad, nil
	}
	b, err := f.YAML()
	if err != nil {
		return nil, nil, fmt.Errorf("draft: %w", err)
	}
	if bad := Validate(b); len(bad) > 0 {
		return b, bad, nil
	}
	return b, nil, nil
}

// checkV6 reports what the form can see wrong with the IPv6 choices (R-WEB-18); the core validator decides the rest (R-VAL-82 to 91,
// R-VAL-121 to 129, R-VAL-331 to 335).
func (f Form) checkV6(add func(string)) {
	switch f.WANv6 {
	case "":
	case "slaac":
	case "static":
		if _, err := netip.ParsePrefix(f.WANv6Address); err != nil {
			add("WAN IPv6 address is not a CIDR (2001:db8:0:1::2/64)")
		}
		if _, err := netip.ParseAddr(f.WANv6Gateway); err != nil {
			add("WAN IPv6 gateway is not an IPv6 address")
		}
	default:
		add("WAN IPv6 mode is not slaac or static")
	}
	if f.WANv6 != "" && f.Topology != Standalone {
		add("IPv6 on the WAN is not offered with a pair: the schema takes only a 6in4 tunnel there")
	}
	v6 := func(what, prefix, addr string) {
		p, err := netip.ParsePrefix(prefix)
		switch {
		case prefix == "":
			add(what + ": the IPv6 prefix is empty (a /64, e.g. 2001:db8:1::/64)")
			return
		case err != nil || !p.Addr().Is6():
			add(what + ": the IPv6 prefix is not a prefix (2001:db8:1::/64)")
			return
		}
		if a, err := netip.ParsePrefix(addr); addr != "" && (err != nil || !p.Contains(a.Addr())) {
			add(what + ": the IPv6 address is not inside the prefix")
		}
		if f.Topology != Standalone && addr == "" {
			add(what + ": a pair needs this node's own IPv6 address")
		}
	}
	if f.LANv6 {
		v6("LAN", f.LANv6Prefix, f.LANv6Address)
		if f.Topology != Standalone {
			if p, err := netip.ParsePrefix(f.LANv6Prefix); err == nil {
				if a, err := netip.ParsePrefix(f.VIPLAN6); err != nil || !p.Contains(a.Addr()) {
					add("the shared LAN IPv6 gateway (vip.lan6) is not an address inside the LAN's IPv6 prefix")
				}
			}
		}
	}
	for i, z := range f.Zones {
		if z.V6 {
			v6(fmt.Sprintf("zone %d (%s)", i+2, z.Name), z.V6Prefix, z.V6Addr)
		}
	}
}

// v6Block is a lan.ipv6 mapping: the /64 prefix and, when the admin gave one, this node's own address (the default is the prefix's ::1).
func v6Block(prefix, addr string) map[string]any {
	b := map[string]any{"prefix": prefix}
	if addr != "" {
		b["address"] = addr
	}
	return b
}
