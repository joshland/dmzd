// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// WireGuard VPN namespaces (spec 08, R-VPN-*): the unit template, per namespace the state JSON, the namespace ruleset and the host
// end of the veth.

// R-VPN-9: the unit template
const vpnUnit = `# dmzd.
[Unit]
Description=dmz VPN network namespace %i
Documentation=man:dmzctl(8)
After=network-pre.target systemd-networkd.service nftables.service
Wants=systemd-networkd.service
ConditionPathExists=/etc/dmz/vpn/%i.json

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/bin/dmz-vpn up %i
ExecReload=/usr/bin/dmz-vpn reload %i
ExecStop=/usr/bin/dmz-vpn down %i
# SR-027: no PrivateTmp/ProtectSystem/ProtectHome here: any of them gives the unit a private mount namespace, and the
# network namespace is a bind mount that has to be visible outside the unit (rig run 85: 'setting the network namespace failed')
NoNewPrivileges=yes
RestrictSUIDSGID=yes
LockPersonality=yes

[Install]
WantedBy=multi-user.target
`

func init() { Register("vpn", renderVPN) }

// vpnNsNft is the ruleset inside the namespace: peers <-> host only, no peer <-> peer unless allowed (R-VPN-*).
// R-FW-36: per namespace /etc/dmz/vpn/<ns>.nft
func vpnNsNft(ns *model.Namespace) string {
	lines := []string{
		"# dmzd (namespace firewall).",
		"table inet dmz_ns",
		"delete table inet dmz_ns",
		"table inet dmz_ns {",
		"    chain input {",
		"        type filter hook input priority filter; policy drop;",
		`        iif "lo" accept`,
		"        ct state invalid drop",
		"        ct state established,related accept",
		"        meta l4proto icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 20/second accept",
	}
	if nsHasV6(ns) { // R-VPN-32: neighbour discovery with the host end's fe80::1 (untracked, so the chain's policy drop would end it: report-31)
		lines = append(lines, "        meta l4proto icmpv6 icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert } accept")
	}
	lines = append(lines, "    }",
		"    chain forward {",
		"        type filter hook forward priority filter; policy drop;",
		"        ct state invalid drop")
	for _, t := range ns.PolicyTunnels() { // R-FW-36, Q-FW-6: as the main ruleset, before established accept and with the SYN mask
		lines = append(lines, `        oifname "`+t.Name+`" meta l4proto tcp tcp flags & (syn|rst) == syn tcp option maxseg size set rt mtu`)
	}
	lines = append(lines, "        ct state established,related accept")
	for _, t := range ns.PolicyTunnels() {
		lines = append(lines, `        iifname "`+t.Name+`" oifname "`+ns.VethNS()+`" accept`)
		lines = append(lines, `        iifname "`+ns.VethNS()+`" oifname "`+t.Name+`" accept`)
		if !t.ClientIsolation {
			lines = append(lines, `        iifname "`+t.Name+`" oifname "`+t.Name+`" accept`)
		}
	}
	lines = append(lines, "    }", "    chain output {", "        type filter hook output priority filter; policy accept;", "    }", "}")
	return strings.Join(lines, "\n") + "\n"
}

func vpnDedup(l []string) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, s := range l {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// vpnHostRoutes are the destinations routed from the main namespace via the namespace's veth.
// R-VPN-7
func vpnHostRoutes(ns *model.Namespace) []string {
	var out []string
	for _, t := range ns.PolicyTunnels() {
		if t.IPsec == nil { // an XFRM interface has no tunnel subnet (R-IPSEC-5)
			out = append(out, t.Addr.Net.String())
		}
		for _, p := range t.Peers {
			if p.Routing != "bird" {
				for _, n := range p.Prefixes {
					out = append(out, n.String())
				}
			}
		}
	}
	return vpnDedup(out)
}

// vpnState builds the namespace state file. gated marks the site peers that only the HA MASTER holds (Q-HA-6, docs/dev/DEVIATIONS.md);
// the keys are absent without HA or without such a peer, so the formula's state files are unchanged.
// R-VPN-6: the state JSON
func vpnState(m *model.Model, ns *model.Namespace) map[string]any {
	gatedAny := false
	tunnels := []any{}
	for _, t := range ns.Tunnels {
		peers := []any{}
		var routes []string
		for _, p := range t.Peers {
			allowed := []string{}
			for _, n := range p.Networks() {
				allowed = append(allowed, n.String())
			}
			var endpoint, keepalive any
			if p.Endpoint != nil {
				endpoint = *p.Endpoint
				if *p.Endpoint != "" {
					keepalive = 25
				}
			}
			pm := map[string]any{
				"name": p.Name, "public_key": p.PublicKey, "allowed_ips": allowed, "endpoint": endpoint, "keepalive": keepalive,
			}
			// R-HA-20: a dialling site peer is held by the MASTER only
			if m.HAGatedPeer(p) {
				pm["ha_gated"] = true
				gatedAny = true
			}
			peers = append(peers, pm)
			for _, n := range p.Prefixes {
				routes = append(routes, n.String())
			}
		}
		tunnels = append(tunnels, map[string]any{
			"name": t.Name, "listen_port": t.ListenPort, "address": t.Addr.String(), "mtu": 1420,
			"key_file": t.KeyDir() + "/private.key", "psk_dir": t.KeyDir(),
			"routes": vpnDedup(routes), "peers": peers,
		})
	}
	st := map[string]any{
		"version": 1, "namespace": ns.Name, "group": ns.Group, "isolated": ns.Isolated,
		"veth_host": ns.VethHost(), "veth_ns": ns.VethNS(),
		"host_ip": ns.HostIP().String(), "ns_ip": ns.NsIP().String(), "prefixlen": ns.Transit.Bits(),
		"host_config": "networkd", "host_routes": vpnHostRoutes(ns),
		"nft_file": paths.VPNStateDir + "/" + ns.Name + ".nft", "tunnels": tunnels,
	}
	if gatedAny {
		st["ha_state_file"] = paths.HAStateFile
	}
	if len(ns.IPsec) > 0 { // R-IPSEC-6: the XFRM interfaces dmz-vpn creates beside charon and moves into the namespace
		xf := []any{}
		for _, t := range ns.IPsec {
			routes := []string{}
			for _, n := range t.IPsec.PeerNets {
				routes = append(routes, n.String())
			}
			xf = append(xf, map[string]any{"name": t.Name, "if_id": int(t.IPsec.IfID), "dev": ipsecXfrmDev, "mtu": ipsecXfrmMTU, "routes": routes})
		}
		st["xfrm"] = xf
	}
	return st
}

// The transit veth's link-local next hops when a namespace carries IPv6 (R-VPN-32); vpnrun.HostLinkLocal and NsLinkLocal are the same addresses.
const (
	vpnHostLL = "fe80::1"
	vpnNsLL   = "fe80::2"
)

// nsHasV6 reports that some network routed through the namespace is IPv6 (R-VPN-32).
func nsHasV6(ns *model.Namespace) bool {
	for _, dst := range vpnHostRoutes(ns) {
		if strings.Contains(dst, ":") {
			return true
		}
	}
	return false
}

func vpnHostNetwork(ns *model.Namespace) string {
	routes := vpnHostRoutes(ns)
	v6 := nsHasV6(ns)
	lines := []string{
		"# dmzd (vpn namespace veth, host end).",
		"[Match]", "Name=" + ns.VethHost(), "",
		"[Network]", "Address=" + ns.HostIP().String() + "/" + itoa(ns.Transit.Bits()),
	}
	if v6 { // R-VPN-32: IPv6 endpoint networks route through fixed link-local next hops (an IPv6 route takes no IPv4 gateway)
		lines = append(lines, "Address="+vpnHostLL+"/64")
	}
	lines = append(lines, "ConfigureWithoutCarrier=yes", "LinkLocalAddressing=no", "IPv6AcceptRA=no", "",
		"[Link]", "RequiredForOnline=no")
	for _, dst := range routes {
		gw := ns.NsIP().String()
		if strings.Contains(dst, ":") {
			gw = vpnNsLL
		}
		lines = append(lines, "", "[Route]", "Destination="+dst, "Gateway="+gw)
	}
	return strings.Join(lines, "\n") + "\n"
}

// renderVPN: one state file, one ruleset and one veth .network per namespace, a unit template once (R-VPN-*).
func renderVPN(m *model.Model, p *plan.Plan) {
	defer renderIPsec(m, p) // R-IPSEC-5: after the namespaces: charon loads the connections once the XFRM interfaces exist
	// R-VPN-5: owned even without vpn:
	p.Own(paths.VPNStateDir+"/*.json", paths.VPNStateDir+"/*.nft", "/etc/systemd/network/*-dmz-vh-*.network")
	if len(m.Namespaces) == 0 {
		return
	}
	p.AddPackage("wireguard-tools", "iproute2")
	p.AddFile("/etc/systemd/system/dmz-vpn@.service", vpnUnit, plan.Component("vpn"), plan.Notify("daemon-reload"))
	for _, ns := range m.Namespaces {
		tag := "vpn:" + ns.Name
		p.VPNNamespaces = append(p.VPNNamespaces, ns.Name)
		p.AddFile(paths.VPNStateDir+"/"+ns.Name+".json", pyJSONDumps(vpnState(m, ns)), plan.Component("vpn"), plan.Mode(0o640), plan.Notify(tag))
		p.AddFile(paths.VPNStateDir+"/"+ns.Name+".nft", vpnNsNft(ns), plan.Component("vpn"), plan.Mode(0o640), plan.Notify(tag),
			plan.Validate(sbin(m, "nft")+" -c -f %s"))
		p.AddFile("/etc/systemd/network/20-dmz-vh-"+ns.Name+".network", vpnHostNetwork(ns), plan.Component("vpn"), plan.Notify("reload networkd"))
		p.AddService("dmz-vpn@"+ns.Name+".service", "vpn", true, "started")
	}
}
