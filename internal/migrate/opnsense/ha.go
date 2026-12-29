// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"net/netip"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// ha maps CARP virtual IPs and hasync onto the `ha` section for a static-VIP pair (R-MIG-8). The export holds one node: the peer's own
// addresses, the cable between the nodes and every secret are for the admin to supply.
func (c *conv) ha(wan *iface, lans []*iface) pyyaml.Map {
	type vip struct {
		key  string
		cidr netip.Prefix
		vhid int
		skew int
	}
	var vips []vip
	for _, v := range c.root.At("virtualip").Children("vip") {
		if v.Str("mode") != "carp" {
			if v.Str("mode") == "ipalias" {
				c.rep.add(Unmapped, "virtual IP", "IP alias %s/%s on %s: add it as `secondary` on the interface by hand", v.Str("subnet"), v.Str("subnet_bits"), v.Str("interface"))
			}
			continue
		}
		a, err := netip.ParseAddr(v.Str("subnet"))
		bits, _ := strconv.Atoi(v.Str("subnet_bits"))
		if err != nil || !a.Is4() {
			c.rep.add(Unmapped, "virtual IP", "CARP address %s on %s is not IPv4", v.Str("subnet"), v.Str("interface"))
			continue
		}
		vh, _ := strconv.Atoi(v.Str("vhid"))
		sk, _ := strconv.Atoi(v.Str("advskew"))
		vips = append(vips, vip{v.Str("interface"), netip.PrefixFrom(a, bits), vh, sk})
	}
	if len(vips) == 0 {
		return c.haFromOptions(wan, lans)
	}
	var wanV, lanV []vip
	for _, v := range vips {
		switch {
		case wan != nil && v.key == wan.key:
			wanV = append(wanV, v)
		case len(lans) > 0 && v.key == lans[0].key:
			lanV = append(lanV, v)
		default:
			c.rep.add(Unmapped, "virtual IP", "CARP address %s on interface %s: dmzd shares addresses on the WAN and the first LAN only", v.cidr, v.key)
		}
	}
	if len(wanV) == 0 && len(lanV) == 0 {
		return nil
	}
	role := "primary"
	switch c.opt.Node {
	case "a":
	case "b":
		role = "secondary"
	default:
		if vips[0].skew > 0 {
			role = "secondary"
		}
		c.rep.add(Review, "ha", "role `%s` taken from the CARP advskew %d (use `--node a|b` to set it)", role, vips[0].skew)
	}
	if len(lans) > 1 {
		c.rep.add(Review, "ha", "%d LAN zones with HA: dmzd's pair shares one LAN address (`ha.vip.lan`), so the validator refuses this file until all but one zone are removed or the pair is split", len(lans))
	}
	c.haOn = true
	c.wanOwn = map[string]bool{} // under HA a forward names a shared address, not this node's own (Q-FW-3)
	for _, x := range wanV {
		c.wanOwn[x.cidr.Addr().String()] = true
	}
	v := pyyaml.Map{}
	var secondary []any
	if len(wanV) > 0 {
		v = append(v, pyyaml.KV{K: "wan", V: wanV[0].cidr.String()})
		for _, x := range wanV[1:] {
			secondary = append(secondary, x.cidr.String())
		}
	}
	if len(lanV) > 0 {
		v = append(v, pyyaml.KV{K: "lan", V: lanV[0].cidr.String()})
		for _, x := range lanV[1:] {
			secondary = append(secondary, x.cidr.String())
		}
	}
	if len(secondary) > 0 {
		v = append(v, pyyaml.KV{K: "secondary", V: secondary})
		c.rep.add(Review, "ha", "%d further CARP address(es) written as `ha.vip.secondary`; check which of the WAN addresses is the main one (the first in the file is `vip.wan`)", len(secondary))
	}
	vrid := 0
	for _, x := range append(lanV, wanV...) {
		vrid = x.vhid
		break
	}
	own, peer := "192.168.255.1/30", "192.168.255.2"
	if role == "secondary" {
		own, peer = "192.168.255.2/30", "192.168.255.1"
	}
	if o := c.opt.HA; o != nil { // the admin's answers replace the export's guesses and the placeholder link (R-MIG-14)
		if o.Role != "" {
			role = o.Role
		}
		if o.OwnAddr != "" {
			own = o.OwnAddr
		}
		if o.PeerAddr != "" {
			peer = o.PeerAddr
		}
		if o.VRID >= 1 && o.VRID <= 255 {
			vrid = o.VRID
		}
	}
	ifc, linkKV := c.haInterface(own)
	h := pyyaml.M("enabled", true, "role", role, "interface", ifc, "peer", peer, "vip", v)
	h = append(h, linkKV...)
	if vrid >= 1 && vrid <= 255 {
		h = append(h, pyyaml.KV{K: "vrid", V: vrid})
	}
	h = append(h, pyyaml.KV{K: "auth_pass_file", V: "/etc/dmz/ha/vrrp.secret"}, pyyaml.KV{K: "sync_key_file", V: "/etc/dmz/ha/sync.key"}, pyyaml.KV{K: "preempt", V: !c.root.On("hasync/disablepreempt")})
	c.rep.add(Mapped, "ha", "%d CARP address(es) as the shared addresses of a static-VIP pair, role %s, VRID %d", len(wanV)+len(lanV), role, vrid)
	if c.opt.HA == nil {
		c.rep.add(Review, "ha", "the HA link is a placeholder: dmzd's pair needs a dedicated cable (`ha.interface`, default 192.168.255.0/30); OPNsense's pfsync rides the %q interface", c.root.Str("hasync/pfsyncinterface"))
	}
	c.rep.add(Review, "ha", "the VRRP password is not copied (R-MIG-2): put one at `/etc/dmz/ha/vrrp.secret` (at most 8 characters, the same on both nodes)")
	if c.opt.ImportSecrets {
		c.rep.add(Review, "ha secret", "`--import-secrets` does not import the CARP password or the HA sync password: dmzd's VRRP password is at most 8 characters and its sync key an HMAC key, neither has the meaning of the export's value (R-MIG-4); set them with `dmzctl secret set /etc/dmz/ha/vrrp.secret` and `dmzctl secret generate`")
	}
	if len(wanV) > 0 && wan.addr.IsValid() {
		c.rep.add(Review, "ha", "this node's own WAN address is %s; the peer's own addresses are not in this export: write its file (`node-b.yml`) from its own export or by hand", wan.addr)
	}
	if p := c.root.Str("hasync/pfsyncpeerip"); p != "" {
		c.rep.add(Review, "ha", "OPNsense's pfsync peer is %s: that is the peer's LAN address, not the new HA link", p)
	}
	if c.root.Str("hasync/synchronizetoip") != "" {
		c.rep.add(Unmapped, "ha", "configuration sync (XMLRPC to %s) is not migrated: dmzd keeps both nodes' files equal itself", c.root.Str("hasync/synchronizetoip"))
	}
	return h
}

// haInterface is `ha.interface` and the `ha.link` key of a pair (R-MIG-14): a dedicated NIC (the admin's MAC, else a placeholder) or, with HAOptions.LinkVLAN, a VLAN
// link `ha0` on the LAN NIC (a LAN with no NIC of its own gets nothing: the validator names it). own is this node's address on the link.
func (c *conv) haInterface(own string) (pyyaml.Map, []pyyaml.KV) {
	o := c.opt.HA
	if o != nil && o.LinkVLAN >= 1 && o.LinkVLAN <= 4094 {
		parent := c.haParent()
		c.links = append(c.links, pyyaml.M("name", "ha0", "kind", "vlan", "parent", parent, "id", o.LinkVLAN))
		c.rep.add(Review, "ha", "the HA link is VLAN %d on `%s` (the LAN NIC): the switch must carry it, and the heartbeat shares that NIC with the LAN's traffic (Q-WEB-5)", o.LinkVLAN, parent)
		return pyyaml.M("link", "ha0", "address", own), []pyyaml.KV{{K: "link", V: pyyaml.M("kind", "vlan", "vlan", o.LinkVLAN)}}
	}
	// the admin's MAC, else the NIC named by --nic NIC=ha, else the MAC given for ha0 (R-MIG-3), else the placeholder macFor writes
	m := c.matchFor("ha0")
	if o != nil && o.LinkMAC != "" {
		m = pyyaml.M("mac", strings.ToLower(o.LinkMAC))
	}
	return pyyaml.M("match", m, "name", "ha0", "address", own), nil
}

// haParent is the link name of the first LAN's NIC (declared when it was not).
func (c *conv) haParent() string {
	for _, i := range c.ifaces {
		if i.key != "wan" && i.key != "lan" && !strings.HasPrefix(i.key, "opt") {
			continue
		}
		if i.key == "lan" {
			dev := i.dev
			if v, ok := c.vlans[dev]; ok {
				dev = v.parent
			}
			c.declare(dev)
			return c.nameFor(dev)
		}
	}
	return "lan0"
}

// haFromOptions writes the `ha` section from the admin's answers when the export has no CARP addresses (R-MIG-14): a pair is a material change from a single
// OPNsense box, so the page and the CLI can say what the export cannot. Nil without HAOptions, or without a shared LAN address.
func (c *conv) haFromOptions(wan *iface, lans []*iface) pyyaml.Map {
	o := c.opt.HA
	if o == nil {
		return nil
	}
	if o.LANVIP == "" && o.WANVIP == "" {
		c.rep.add(Review, "ha", "an HA pair needs a shared address: give the LAN (and the WAN) address both nodes share")
		return nil
	}
	if o.WANVIP == "" && wan != nil {
		c.rep.add(Review, "ha", "a gateway-mode WAN needs a shared WAN address (`ha.vip.wan`): the validator refuses the file until it is set")
	}
	role := o.Role
	if role == "" {
		role = "primary"
		if c.opt.Node == "b" {
			role = "secondary"
		}
	}
	own, peer := "192.168.255.1/30", "192.168.255.2"
	if role == "secondary" {
		own, peer = "192.168.255.2/30", "192.168.255.1"
	}
	if o.OwnAddr != "" {
		own = o.OwnAddr
	}
	if o.PeerAddr != "" {
		peer = o.PeerAddr
	}
	c.haOn = true
	v := pyyaml.Map{}
	if o.WANVIP != "" {
		v = append(v, pyyaml.KV{K: "wan", V: o.WANVIP})
	}
	if o.LANVIP != "" {
		v = append(v, pyyaml.KV{K: "lan", V: o.LANVIP})
	}
	if len(lans) > 1 { // R-HA-19: every zone after the first needs a shared address of its own
		zv := pyyaml.Map{}
		for _, z := range lans[1:] {
			name := zoneName(z)
			if a := o.ZoneVIPs[name]; a != "" {
				zv = append(zv, pyyaml.KV{K: name, V: []any{a}})
			} else {
				c.rep.add(Review, "ha", "zone `%s` needs a shared address (`ha.vip.zones.%s`): give one in the same network, not this node's own", name, name)
			}
		}
		if len(zv) > 0 {
			v = append(v, pyyaml.KV{K: "zones", V: zv})
		}
	}
	ifc, linkKV := c.haInterface(own)
	h := pyyaml.M("enabled", true, "role", role, "interface", ifc, "peer", peer, "vip", v)
	h = append(h, linkKV...)
	if o.VRID >= 1 && o.VRID <= 255 {
		h = append(h, pyyaml.KV{K: "vrid", V: o.VRID})
	}
	h = append(h, pyyaml.KV{K: "auth_pass_file", V: "/etc/dmz/ha/vrrp.secret"}, pyyaml.KV{K: "sync_key_file", V: "/etc/dmz/ha/sync.key"}, pyyaml.KV{K: "preempt", V: true})
	c.rep.add(Mapped, "ha", "an HA pair from your answers (no CARP addresses in the export): role %s, shared LAN %s", role, o.LANVIP)
	c.rep.add(Review, "ha", "the VRRP password is not copied (R-MIG-2): put one at `/etc/dmz/ha/vrrp.secret` (at most 8 characters, the same on both nodes)")
	return h
}

// mgmt is R-MIG-27 (report-180): with Options.Mgmt, a VLAN link `mgmt0` on the LAN NIC and a plain interface (R-NET-17) on it with the management
// address. A box whose networks are all VLANs on one NIC is reached on such a VLAN before its takeover; with the same VLAN and address in the file the
// takeover moves the admin's session onto dmzd's VLAN instead of cutting it (R-APPLY-66). Nil without the option.
func (c *conv) mgmt() pyyaml.Map {
	o := c.opt.Mgmt
	if o == nil {
		return nil
	}
	parent := c.haParent()
	c.links = append(c.links, pyyaml.M("name", "mgmt0", "kind", "vlan", "parent", parent, "id", o.VLAN))
	c.rep.add(Mapped, "management", "the management address %s on VLAN %d of `%s` (`mgmt0`): the takeover keeps your session on it (R-MIG-27)", o.Addr, o.VLAN, parent)
	c.rep.add(Review, "management", "`mgmt0` is a plain interface: the firewall admits nothing new on it (R-FW-51), so after the takeover log in on the LAN address; the session open during the takeover keeps working. Remove `mgmt0` from node.yml once you no longer need it")
	return pyyaml.M("link", "mgmt0", "addresses", []any{o.Addr})
}
