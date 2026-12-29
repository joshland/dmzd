// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"fmt"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func init() { Register("network", renderNetwork) }

const networkDir = "/etc/systemd/network"

// networkPy prints an optional string as Python does (None when absent).
func networkPy(s *string) string {
	if s == nil {
		return "None"
	}
	return *s
}

func networkSet(s *string) bool { return s != nil && *s != "" }

func networkYes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func networkMatch(mac string, name *string) string {
	if mac != "" {
		// report-134: a VLAN, bridge or bond carries this MAC too; matched, udev renames it to the NIC's name, fails and drops its event
		return "MACAddress=" + mac + "\nType=!vlan bridge bond"
	}
	return "OriginalName=" + networkPy(name)
}

// networkLinkFile is the .link file that gives a NIC its stable name (R-NET link naming).
// R-LINK-1: MACAddress= (with Type=!vlan bridge bond, report-134) or OriginalName=, then Name=
func networkLinkFile(l model.Link, label string) string {
	return fmt.Sprintf("# dmzd (%s).\n[Match]\n%s\n\n[Link]\nName=%s\n", label, networkMatch(l.Mac, l.MatchName), l.Name)
}

type networkTopology struct {
	links   map[string]*model.NetLink
	vlans   map[string][]*model.NetLink
	master  map[string]*model.NetLink
	carried map[string]bool
}

func networkTopo(m *model.Model) *networkTopology {
	t := &networkTopology{map[string]*model.NetLink{}, map[string][]*model.NetLink{}, map[string]*model.NetLink{}, map[string]bool{}}
	for i := range m.Links {
		l := &m.Links[i]
		t.links[l.Name] = l
		if l.Kind == "vlan" && l.Parent != nil {
			t.vlans[*l.Parent] = append(t.vlans[*l.Parent], l)
		}
		for _, e := range l.Members {
			if networkSet(e.Link) {
				t.master[*e.Link] = l
			}
		}
	}
	add := func(v *string) {
		if networkSet(v) {
			t.carried[*v] = true
		}
	}
	add(m.Wan.Via)
	for _, l := range m.Lans {
		add(l.Via)
	}
	if m.Ha != nil {
		add(m.Ha.Link.Via)
	}
	return t
}

// children: the VLAN= lines for `name`'s [Network] section and the [BridgeVLAN] sections.
// R-LINK-8: VLAN children in links: order
func (t *networkTopology) children(name string) ([]string, string) {
	var lines []string
	kids := t.vlans[name]
	for _, k := range kids {
		lines = append(lines, "VLAN="+k.Name)
	}
	extra := ""
	if l := t.links[name]; l != nil && l.Kind == "bridge" && l.VlanFiltering {
		for _, k := range kids {
			extra += fmt.Sprintf("\n[BridgeVLAN]\nVLAN=%s\n", sysctlOptInt(k.Vid))
		}
	}
	return lines, extra
}

// R-LINK-9: a member's .network
func networkMemberNet(master *model.NetLink, e model.Member, label string, primary bool, lldp []string) string {
	kind := "Bridge"
	if master.Kind == "bond" {
		kind = "Bond"
	}
	net := []string{"[Network]", kind + "=" + master.Name}
	if primary {
		net = append(net, "PrimarySlave=yes")
	}
	net = append(net, "LinkLocalAddressing=no", "IPv6AcceptRA=no")
	net = append(net, lldp...) // R-LINK-14: the top-level default reaches a member NIC
	var match string
	switch {
	case networkSet(e.Link):
		match = "Name=" + *e.Link
	case e.Mac != "":
		// R-LINK-2: a bond rewrites its members' MACs
		match = "PermanentMACAddress=" + e.Mac
	default:
		match = "OriginalName=" + networkPy(e.MatchName)
	}
	text := fmt.Sprintf("# dmzd (%s).\n[Match]\n%s\n\n", label, match) + strings.Join(net, "\n") + "\n"
	if master.Kind == "bridge" && master.VlanFiltering {
		ids := append([]int64{}, e.Vlans...)
		pvid := int64(0)
		if e.Pvid != nil {
			pvid = *e.Pvid
		}
		if pvid != 0 {
			found := false
			for _, v := range ids {
				found = found || v == pvid
			}
			if !found {
				ids = append(ids, pvid)
			}
		}
		for _, v := range ids {
			text += fmt.Sprintf("\n[BridgeVLAN]\nVLAN=%d\n", v)
			if pvid == v {
				text += fmt.Sprintf("PVID=%d\n", v)
			}
			for _, u := range e.Untagged {
				if u == v {
					text += fmt.Sprintf("EgressUntagged=%d\n", v)
					break
				}
			}
		}
	}
	return text + "\n[Link]\nRequiredForOnline=no\n"
}

// R-LINK-6: 05-dmz-link-<name>.netdev for a bond, bridge or vlan
func networkNetdev(l *model.NetLink) string {
	out := []string{fmt.Sprintf("# dmzd (link %s).", l.Name), "[NetDev]", "Name=" + l.Name, "Kind=" + l.Kind}
	if l.MTU != nil && *l.MTU != 0 {
		out = append(out, fmt.Sprintf("MTUBytes=%d", *l.MTU))
	}
	switch l.Kind {
	case "bond":
		out = append(out, "", "[Bond]", "Mode="+networkPy(l.Mode))
		if networkSet(l.LacpRate) {
			out = append(out, "LACPTransmitRate="+*l.LacpRate)
		}
		if networkSet(l.Hash) {
			out = append(out, "TransmitHashPolicy="+*l.Hash)
		}
		out = append(out, "MIIMonitorSec="+sysctlOptInt(l.Miimon)+"ms")
	case "bridge":
		out = append(out, "", "[Bridge]", "STP="+networkYes(l.Stp), "VLANFiltering="+networkYes(l.VlanFiltering))
	case "vlan":
		out = append(out, "", "[VLAN]", "Id="+sysctlOptInt(l.Vid))
	}
	return strings.Join(out, "\n") + "\n"
}

// renderNetwork: the systemd-networkd files of the declared links, WAN, LANs and the HA link (R-NET, R-V6, R-HA, R-SW-3).
// linkMTU is the last line of the [Link] section of the .network that configures the interface name: `MTUBytes=<mtu>` when name is a declared link
// with an mtu, else "" (R-LINK-3, Q-LINK-4 C). networkd sets it at every reconfigure, so the apply changes the running MTU; the .link (ethernet) or
// .netdev line acts only when udev or networkd creates the device (report-138). A bond or bridge member's .network does not call it: the member
// takes the master's MTU.
func linkMTU(m *model.Model, name string) string {
	for i := range m.Links {
		if l := &m.Links[i]; l.Name == name && l.MTU != nil && *l.MTU != 0 {
			return fmt.Sprintf("MTUBytes=%d\n", *l.MTU)
		}
	}
	return ""
}

func renderNetwork(m *model.Model, p *plan.Plan) {
	// R-NET-1, R-NET-2: every networkd file under /etc/systemd/network, in this order
	p.Own(networkDir + "/*-dmz-*")
	add := func(name, text, _ string) {
		p.AddFile(networkDir+"/"+name, text, plan.Component("network"), plan.Notify("reload networkd"))
	}
	top := networkTopo(m)
	networkLinks(m, top, add)
	carried := func(via *string) ([]string, string) {
		if networkSet(via) {
			return top.children(*via)
		}
		return nil, ""
	}
	if m.Ha != nil && m.Ha.Shared != nil {
		networkSharedWan(m, add)
	} else {
		networkWan(m, add, carried)
	}
	networkUplinks(m, add, carried)
	networkInterfaces(m, add, carried) // R-NET-17
	networkLans(m, add, carried)
	networkHaLink(m, add, carried)
	networkWaitOnline(m, p)
	p.AddService("systemd-networkd.service", "network", true, "started")
}

// networkLinks writes the files of the declared links (R-LINK-1 to R-LINK-9): a .link or .netdev per link, the .network of a link that is neither
// carried nor a member, and each member's .network.
func networkLinks(m *model.Model, top *networkTopology, add func(string, string, string)) {
	for i := range m.Links {
		l := &m.Links[i]
		if l.Kind == "ethernet" {
			body := fmt.Sprintf("# dmzd (link %s).\n[Match]\n%s\n\n[Link]\nName=%s\n", l.Name, networkMatch(l.Mac, l.MatchName), l.Name)
			if l.MTU != nil && *l.MTU != 0 {
				// R-LINK-3: the last line of [Link]
				body += fmt.Sprintf("MTUBytes=%d\n", *l.MTU)
			}
			add("10-dmz-link-"+l.Name+".link", body, "")
		} else {
			add("05-dmz-link-"+l.Name+".netdev", networkNetdev(l), "")
		}
		if top.carried[l.Name] {
			continue
		}
		if master, ok := top.master[l.Name]; ok {
			var e model.Member
			for _, x := range master.Members {
				if networkSet(x.Link) && *x.Link == l.Name {
					e = x
					break
				}
			}
			prim := master.Primary != nil && *master.Primary == l.Name
			var lldp []string
			if l.Kind == "ethernet" { // a bond or VLAN that is itself a bridge member is no port
				lldp = networkLinkLLDP(m)
			}
			add("10-dmz-link-"+l.Name+".network", networkMemberNet(master, e, "link "+l.Name, prim, lldp), "")
			continue
		}
		// R-LINK-7: a declared link that is neither carried nor a member
		net := []string{"[Network]", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "ConfigureWithoutCarrier=yes"}
		if l.Kind == "ethernet" { // R-LINK-14: LLDP is a physical-port protocol; a bond, bridge or VLAN device gets none
			net = append(net, networkLinkLLDP(m)...)
		}
		kids, extra := top.children(l.Name)
		add("10-dmz-link-"+l.Name+".network",
			fmt.Sprintf("# dmzd (link %s).\n[Match]\nName=%s\n\n", l.Name, l.Name)+strings.Join(append(net, kids...), "\n")+
				"\n"+extra+"\n[Link]\nRequiredForOnline=no\n"+linkMTU(m, l.Name), "")
	}
	for i := range m.Links {
		l := &m.Links[i]
		for j, e := range l.Members {
			if !networkSet(e.Link) {
				add(fmt.Sprintf("10-dmz-member-%s-%d.network", l.Name, j), networkMemberNet(l, e, fmt.Sprintf("%s member %d", l.Name, j), false, networkLinkLLDP(m)), "")
			}
		}
	}
}

// LinkFiles is the link part of the network renderer alone, by file name (R-CLI-120, Q-CLI-28): what `dmzctl links apply` writes for a node.yml that
// declares links and no role yet (model.ResolveLinksOnly). The files are the ones the full render writes for the same links.
func LinkFiles(m *model.Model) map[string]string {
	out := map[string]string{}
	networkLinks(m, networkTopo(m), func(name, text, _ string) {
		if !strings.HasSuffix(text, "\n") {
			text += "\n"
		}
		out[name] = text
	})
	return out
}

// NetworkDir is where the networkd files are (R-NET-1).
const NetworkDir = networkDir

// R-NET-4: the shared WAN files
func networkSharedWan(m *model.Model, add func(string, string, string)) {
	sh := m.Ha.Shared
	under := m.Wan.Link
	under.Name = sh.Underlay
	add("10-dmz-wan.link", networkLinkFile(under, "wan underlay"), "")
	net := []string{"[Network]"}
	if sh.UnderlayAddr != nil {
		net = append(net, "Address="+sh.UnderlayAddr.String())
	}
	net = append(net, "LinkLocalAddressing=no", "IPv6AcceptRA=no", "LLDP=no", "EmitLLDP=no", "ConfigureWithoutCarrier=yes")
	text := fmt.Sprintf("# dmzd (wan underlay).\n[Match]\nName=%s\n\n", sh.Underlay) + strings.Join(net, "\n") + "\n"
	if sh.UnderlayGateway != nil {
		text += fmt.Sprintf("\n[Route]\nGateway=%s\nMetric=1000\n", sh.UnderlayGateway)
		for _, r := range sh.UnderlayRoutes {
			text += fmt.Sprintf("\n[Route]\nDestination=%s\nGateway=%s\n", r, sh.UnderlayGateway)
		}
	}
	add("10-dmz-wan.network", text+"\n[Link]\nRequiredForOnline=no\n"+linkMTU(m, sh.Underlay), "")
	add("10-dmz-wan-shared.network",
		"# dmzd (shared WAN device, SPEC 9.9): created by the HA scripts on the active node only.\n"+
			fmt.Sprintf("[Match]\nName=%s\n\n[Link]\nUnmanaged=yes\n", m.Wan.Name), "")
}

// R-NET-3: 10-dmz-wan.network
func networkWan(m *model.Model, add func(string, string, string), carried func(*string) ([]string, string)) {
	w := m.Wan
	if !networkSet(w.Via) {
		add("10-dmz-wan.link", networkLinkFile(w.Link, "wan"), "")
	}
	net := []string{"[Network]"}
	if w.DHCP {
		net = append(net, "DHCP=ipv4")
	} else if m.SplitLive() {
		// R-SPLIT-12: no node IPv4 on the WAN; the default route is on-link, and the kernel takes its source from the WAN VIP the node holds (a
		// node that holds no slice has no IPv4 way out, Q-HA-49 6)
	} else {
		net = append(net, "Address="+networkIface(w.Addr))
		for _, s := range w.Secondary {
			net = append(net, "Address="+s.String())
		}
		if w.Mode == "gateway" && w.Gateway != nil && m.Members() == nil { // R-MWAN-3: with uplinks the default route goes into the WAN's table
			net = append(net, "Gateway="+w.Gateway.String())
		}
	}
	var v6 *model.WanV6
	if w.IPv6 != nil && (w.IPv6.Mode == "static" || w.IPv6.Mode == "slaac") {
		v6 = w.IPv6
	}
	// R-V6-3: a static WAN v6 address and gateway after the IPv4 lines
	if v6 != nil && v6.Mode == "static" {
		net = append(net, "Address="+networkIface(v6.Addr), "Gateway="+networkAddr(v6.Gateway))
	}
	ll, ra := "LinkLocalAddressing=no", "IPv6AcceptRA=no"
	if v6 != nil {
		// R-V6-4: slaac accepts RAs
		ll = "LinkLocalAddressing=ipv6"
		if v6.Mode == "slaac" {
			ra = "IPv6AcceptRA=yes"
		}
	}
	if m.PD != nil { // DHCPv6 prefix delegation: the WAN takes its own address by SLAAC or DHCPv6 and asks for the LAN prefix (Q-FEAT-3, RFC 7084)
		ll, ra = "LinkLocalAddressing=ipv6", "IPv6AcceptRA=yes"
		dhcp := "DHCP=ipv6"
		for i, l := range net {
			if l == "DHCP=ipv4" {
				net, dhcp = append(net[:i], net[i+1:]...), "DHCP=yes" // a DHCP WAN asks for both
				break
			}
		}
		net = append(net, dhcp)
	}
	net = append(append(net, ll, ra), networkLLDP(m, w.Link, true)...)
	members := m.Members()
	if members != nil {
		net = append(net, memberKeepsConfig)
	}
	kids, extra := carried(w.Via)
	text := fmt.Sprintf("# dmzd (wan).\n[Match]\nName=%s\n\n", w.Name) + strings.Join(append(net, kids...), "\n") + "\n" + extra
	if w.DHCP {
		text += "\n[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\n"
		if members != nil {
			text += fmt.Sprintf("RouteTable=%d\n", members[0].Table())
		}
	}
	if v6 != nil && v6.Mode == "slaac" {
		text += "\n[IPv6AcceptRA]\nUseDNS=no\n"
	}
	if m.PD != nil {
		text += "\n[IPv6AcceptRA]\nUseDNS=no\nDHCPv6Client=always\n\n[DHCPv6]\nUseDNS=no\nUseNTP=no\nPrefixDelegationHint=::/" + strconv.FormatInt(m.PD.Hint, 10) + "\n"
	}
	if members != nil {
		text += networkMemberRoutes(members[0], true)
	}
	online := "routable"
	if m.SplitLive() && w.Gateway != nil {
		text += "\n[Route]\nGateway=" + w.Gateway.String() + "\nGatewayOnLink=yes\n"
		online = "carrier" // routable only while the node holds a WAN VIP: a boot must not wait for it
	}
	text += "\n[Link]\nRequiredForOnline=" + online + "\n" + linkMTU(m, w.Name)
	add("10-dmz-wan.network", text, "")
}

// memberKeepsConfig is in every multi-WAN member's [Network] (R-MWAN-3): networkd keeps the member's rules, routes and lease through a carrier loss.
// Without it the WAN's carrier loss takes the suppress rule (priority 100) with it, and every marked packet, the replies to the LAN included, follows the
// uplink's table (the bed, V30). The selector sees the carrier itself (R-MWAN-6).
const memberKeepsConfig = "IgnoreCarrierLoss=yes"

// networkMemberRoutes are a multi-WAN member's routing sections (R-MWAN-3): its default route in its own table (a static member; a DHCP one has
// RouteTable= in [DHCPv4]) and its mark rule; the WAN's file also holds the rule that lets the main table's specific routes win and the one that
// sends an unmarked packet out by the WAN; every member's file holds its fallback rule (32000 plus its index). networkd owns every route and rule; marks are decimal here.
func networkMemberRoutes(x model.UplinkMember, wan bool) string {
	text := ""
	if !x.DHCP && x.Gw != nil {
		text += fmt.Sprintf("\n[Route]\nGateway=%s\nTable=%d\n", x.Gw, x.Table())
	}
	if wan {
		text += "\n[RoutingPolicyRule]\nTable=main\nSuppressPrefixLength=0\nPriority=100\n"
	}
	text += fmt.Sprintf("\n[RoutingPolicyRule]\nFirewallMark=%d\nTable=%d\nPriority=%d\n", x.Mark(), x.Table(), 1000+x.Index)
	// an unmarked packet's first lookup: the members' tables in order, so the box's own connection finds a route (and a source address) when the WAN's
	// table is empty (networkd removes a DHCP lease's routes with the carrier); mwan_out then routes it by the pick
	text += fmt.Sprintf("\n[RoutingPolicyRule]\nTable=%d\nPriority=%d\n", x.Table(), 32000+x.Index)
	return text
}

// networkUplinks are the files of each uplink (R-MWAN-3): a .link for a matched NIC and a .network with its address, its default route in its own
// table and its mark rule; never required for online, so a backup that is down does not hold the boot.
func networkUplinks(m *model.Model, add func(string, string, string), carried func(*string) ([]string, string)) {
	members := m.Members()
	for i, u := range m.Uplinks {
		x := members[i+1]
		if !networkSet(u.Via) {
			add("10-dmz-uplink-"+u.Name+".link", networkLinkFile(u.Link, "uplink "+u.Name), "")
		}
		net := []string{"[Network]"}
		if u.DHCP {
			net = append(net, "DHCP=ipv4")
		} else {
			net = append(net, "Address="+networkIface(u.Addr))
		}
		net = append(append(append(net, "LinkLocalAddressing=no", "IPv6AcceptRA=no"), networkLLDP(m, u.Link, true)...), memberKeepsConfig)
		kids, extra := carried(u.Via)
		text := fmt.Sprintf("# dmzd (uplink %s).\n[Match]\nName=%s\n\n", u.Name, u.Name) + strings.Join(append(net, kids...), "\n") + "\n" + extra
		if u.DHCP {
			text += fmt.Sprintf("\n[DHCPv4]\nUseDNS=no\nUseNTP=no\nUseHostname=no\nRouteTable=%d\n", x.Table())
		}
		text += networkMemberRoutes(x, false)
		text += "\n[Link]\nRequiredForOnline=no\n" + linkMTU(m, u.Name)
		add("10-dmz-uplink-"+u.Name+".network", text, "")
	}
}

// networkInterfaces are the files of each plain interface (R-NET-17, Q-NET-11): a .link for a matched NIC and a .network with its addresses and
// routes, no DHCP, no router advertisements and no link-local address; never required for online. The firewall closes it (R-FW-51).
func networkInterfaces(m *model.Model, add func(string, string, string), carried func(*string) ([]string, string)) {
	for _, it := range m.Interfaces {
		switch {
		case it.Dummy: // Q-NET-12: dmzd creates the device; nothing to match, no LLDP
			add("10-dmz-if-"+it.Name+".netdev", fmt.Sprintf("# dmzd (dummy interface %s, Q-NET-12).\n[NetDev]\nName=%s\nKind=dummy\n", it.Name, it.Name), "")
		case !networkSet(it.Via):
			add("10-dmz-if-"+it.Name+".link", networkLinkFile(it.Link, "interface "+it.Name), "")
		}
		net := []string{"[Network]"}
		for _, a := range it.Addrs {
			net = append(net, "Address="+a.String())
		}
		net = append(net, "DHCP=no", "IPv6AcceptRA=no", "LinkLocalAddressing=no", "ConfigureWithoutCarrier=yes")
		if !it.Dummy {
			net = append(net, networkLLDP(m, it.Link, false)...)
		}
		kids, extra := carried(it.Via)
		text := fmt.Sprintf("# dmzd (interface %s).\n[Match]\nName=%s\n\n", it.Name, it.Name) + strings.Join(append(net, kids...), "\n") + "\n" + extra
		for _, r := range it.Routes {
			text += fmt.Sprintf("\n[Route]\nDestination=%s\nGateway=%s\n", r.To, r.Via)
		}
		text += "\n[Link]\nRequiredForOnline=no\n" + linkMTU(m, it.Name)
		add("10-dmz-if-"+it.Name+".network", text, "")
	}
}

// networkLLDP are the [Network] lines of LLDP for a physical NIC (R-LINK-14, Q-LINK-2): `LLDP=yes` where reception is enabled, `EmitLLDP=nearest-bridge`
// only where advertising is. Nothing is written by default, and nothing for a link that sits on a VLAN or other declared device (`via`): LLDP is a
// physical-port protocol. The WAN advertises only on its own `advertise: true` (warned about: AL-LINK-1).
func networkLLDP(m *model.Model, l model.Link, wan bool) []string {
	if networkSet(l.Via) {
		return nil
	}
	recv, send := m.LLDPFor(l, wan)
	var out []string
	if recv {
		out = append(out, "LLDP=yes")
	}
	if send {
		out = append(out, "EmitLLDP=nearest-bridge")
	}
	return out
}

// networkLinkLLDP are the LLDP lines of a declared physical link that is no WAN, LAN or HA interface (a `10-dmz-link-*` file or a bond or bridge member
// file, R-LINK-14): such a link has no `lldp:` key of its own, so only the top-level default reaches it (receive and send, never the WAN's rule).
func networkLinkLLDP(m *model.Model) []string {
	return networkLLDP(m, model.Link{}, false)
}

func networkIface(i *model.Iface) string {
	if i == nil {
		return "None"
	}
	return i.String()
}

func networkAddr(a interface{ String() string }) string { return a.String() }

// routesOf is the [Route] sections of the static routes on zone (R-RT-2): destination, gateway and metric in the zone's .network.
func routesOf(m *model.Model, zone string) string {
	var b strings.Builder
	for _, r := range m.Routes {
		if r.Zone != zone {
			continue
		}
		b.WriteString("\n[Route]\nDestination=" + r.To.String() + "\nGateway=" + r.Via.String() + "\n")
		if r.Metric > 0 {
			b.WriteString("Metric=" + strconv.FormatInt(r.Metric, 10) + "\n")
		}
	}
	return b.String()
}

// R-NET-5: one set of files per LAN zone, in file order
func networkLans(m *model.Model, add func(string, string, string), carried func(*string) ([]string, string)) {
	for i, l := range m.Lans {
		suffix := ""
		if i != 0 {
			suffix = "-" + l.Zone
		}
		if !networkSet(l.Via) {
			add("10-dmz-lan"+suffix+".link", networkLinkFile(l.Link, "lan"+suffix), "")
		}
		net := []string{"[Network]", "Address=" + networkIface(l.Addr)}
		if self, _, ok := m.SplitLL(); ok {
			// R-SPLIT-12: no node IPv4 on a live interface (its slices' VIPs come and go with the elector); the node's own address is the fixed
			// link-local the peer pins
			net = []string{"[Network]", "Address=" + self.String() + "/64"}
		}
		for _, x := range l.Secondary {
			net = append(net, "Address="+x.String())
		}
		v6 := l.IPv6
		if v6 != nil {
			net = append(net, "Address="+v6.Addr.String())
		}
		pd := m.PDFor(l)
		ll := "LinkLocalAddressing=no"
		if v6 != nil || pd != nil || m.HeartbeatLL(l.Name) {
			ll = "LinkLocalAddressing=ipv6"
		}
		net = append(net, "ConfigureWithoutCarrier=yes", ll)
		if m.SplitLive() { // only the fixed address: a generated fe80:: beside it would be the source the peer does not pin
			net[len(net)-1] = "LinkLocalAddressing=ipv6"
			net = append(net, "IPv6LinkLocalAddressGenerationMode=none")
		}
		net = append(append(net, "IPv6AcceptRA=no"), networkLLDP(m, l.Link, false)...)
		// R-V6-5, R-V6-6: the zone's v6 address, and RA by networkd without HA
		sendRA := v6 != nil && v6.Ra && m.Ha == nil // with HA, radvd runs on the master only
		if sendRA {
			net = append(net, "IPv6SendRA=yes")
		}
		if pd != nil { // a /64 of the delegated prefix, announced by networkd itself (DHCPPrefixDelegation)
			net = append(net, "DHCPPrefixDelegation=yes", "IPv6SendRA=yes")
		}
		kids, extra := carried(l.Via)
		ra := ""
		if pd != nil {
			ra = "\n[DHCPPrefixDelegation]\nUplinkInterface=" + m.Wan.Name + "\nSubnetId=" + strconv.FormatInt(pd.SubnetID, 10) + "\nAnnounce=yes\nAssign=yes\n" +
				"\n[IPv6SendRA]\nManaged=no\nOtherInformation=no\nRouterLifetimeSec=1800\nEmitDNS=" + map[bool]string{true: "yes", false: "no"}[pd.Dns] + "\n"
		}
		if sendRA {
			ra = "\n[IPv6SendRA]\nManaged=no\nOtherInformation=no\nRouterLifetimeSec=1800\n"
			if len(v6.Dns) > 0 {
				var d []string
				for _, a := range v6.Dns {
					d = append(d, a.String())
				}
				ra += "EmitDNS=yes\nDNS=" + strings.Join(d, " ") + "\n"
			} else {
				ra += "EmitDNS=no\n"
			}
			ra += fmt.Sprintf("\n[IPv6Prefix]\nPrefix=%s\nOnLink=yes\nAddressAutonomousConfiguration=yes\n", v6.Prefix)
		}
		add("10-dmz-lan"+suffix+".network",
			fmt.Sprintf("# dmzd (lan%s).\n[Match]\nName=%s\n\n", suffix, l.Name)+strings.Join(append(net, kids...), "\n")+
				"\n"+extra+ra+routesOf(m, l.Zone)+"\n[Link]\nRequiredForOnline=no\n"+linkMTU(m, l.Name), "")
	}
}

// R-NET-6: 10-dmz-ha.network
func networkHaLink(m *model.Model, add func(string, string, string), carried func(*string) ([]string, string)) {
	if m.Ha == nil {
		return
	}
	h := m.Ha.Link
	if !networkSet(h.Via) {
		add("10-dmz-ha.link", networkLinkFile(h, "ha"), "")
	}
	kids, extra := carried(h.Via)
	k := ""
	for _, x := range kids {
		k += x + "\n"
	}
	haLL := "no"
	if m.Ha.LinkLocal() { // Q-HA-9: networkd with LinkLocalAddressing=no switches the kernel's address generation off, so no fe80:: for the heartbeat
		haLL = "ipv6"
	}
	online := "no"
	if m.Ha.Shared != nil { // R-SW-45 (Q-NET-6): the shared WAN is unmanaged and its underlay does not count, so the HA link is the one that does
		online = "degraded"
	}
	lldp := ""
	for _, x := range networkLLDP(m, h, false) {
		lldp += x + "\n"
	}
	fixed := ""
	if self, _, ok := m.SplitLL(); ok { // R-SPLIT-12: the elector's path on the HA link pins the peer's fixed link-local too
		haLL, fixed = "ipv6", "Address="+self.String()+"/64\n"
	}
	gen := ""
	if fixed != "" {
		gen = "IPv6LinkLocalAddressGenerationMode=none\n"
	}
	add("10-dmz-ha.network",
		fmt.Sprintf("# dmzd (ha).\n[Match]\nName=%s\n\n[Network]\nAddress=%s\n", h.Name, networkIface(h.Addr))+fixed+
			"ConfigureWithoutCarrier=yes\nLinkLocalAddressing="+haLL+"\n"+gen+"IPv6AcceptRA=no\n"+lldp+k+extra+"\n[Link]\nRequiredForOnline="+online+"\n"+linkMTU(m, h.Name), "")
}

// waitOnlineDropin caps systemd-networkd-wait-online for a shared-WAN pair (R-SW-45, Q-NET-6 option D): a dead HA link at boot must not hold Kea,
// keepalived and the resolvers (all After=network-online.target) for the default 120 s.
const waitOnlineDropin = "/etc/systemd/system/systemd-networkd-wait-online.service.d/dmz-online.conf"

const waitOnlineDropinText = `# dmzd (R-SW-45, Q-NET-6): a shared-WAN pair counts only its HA link for network-online; wait at most 10 s for it.
[Service]
ExecStart=
ExecStart=/usr/lib/systemd/systemd-networkd-wait-online --timeout=10
`

func networkWaitOnline(m *model.Model, p *plan.Plan) {
	p.OwnQuiet(waitOnlineDropin) // every plan owns it, so a document that stops sharing its WAN removes the cap; plan.json is unchanged
	if m.Ha != nil && m.Ha.Shared != nil {
		p.AddFile(waitOnlineDropin, waitOnlineDropinText, plan.Component("network"), plan.Notify("daemon-reload"))
	}
}
