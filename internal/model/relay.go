// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"

	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// resolveRelay reads one validated lan.dhcp.relay_subnets entry (R-DHCP-10). The gateway is the subnet's first address unless the document names one.
func resolveRelay(e dict) RelaySubnet {
	lo, hi, err := validate.ParseRange(get(e, "range"))
	if err != nil {
		panic(err)
	}
	net := must(netip.ParsePrefix(str(get(e, "subnet")))).Masked()
	r := RelaySubnet{Net: net, Range: IPRange{lo, hi}, Via: ip4(get(e, "via")), Gateway: net.Addr().Next()}
	if has(e, "gateway") {
		r.Gateway = ip4(get(e, "gateway"))
	}
	r.DhcpOptions = resolveDhcpOptions(sub(e, "options"))
	return r
}

// resolveDhcpOptions reads an `options` mapping (R-DHCP-12, R-DHCP-16); a missing mapping gives the zero value.
func resolveDhcpOptions(o dict) DhcpOptions {
	var d DhcpOptions
	if l, ok := get(o, "dns_servers").([]any); ok {
		d.DnsServers = addrs4(l)
	}
	if l, ok := get(o, "ntp_servers").([]any); ok {
		d.NtpServers = addrs4(l)
	}
	d.Domain = optStr(get(o, "domain"))
	d.TftpServer, _ = get(o, "tftp_server").(string)
	d.BootFile, _ = get(o, "boot_file").(string)
	return d
}

// optDhcpOptions is resolveDhcpOptions for a key that may be absent: nil then.
func optDhcpOptions(d dict, key string) *DhcpOptions {
	if !has(d, key) {
		return nil
	}
	o := resolveDhcpOptions(sub(d, key))
	return &o
}

// relayRoutes are the routes back to the relay subnets (R-DHCP-11): each is a static route of its zone, so networkd, the anti-spoof rule and the zone's
// address set treat it like a `routes:` entry (R-RT-2, R-RT-3).
func relayRoutes(lans []*Lan) []Route {
	var out []Route
	for _, l := range lans {
		for _, r := range l.Dhcp.RelaySubnets {
			out = append(out, Route{To: r.Net, Via: r.Via, Zone: l.Zone, Name: "relay " + r.Net.String()})
		}
	}
	return out
}
