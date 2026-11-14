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
	o := sub(e, "options")
	if l, ok := get(o, "dns_servers").([]any); ok {
		r.DnsServers = addrs4(l)
	}
	if l, ok := get(o, "ntp_servers").([]any); ok {
		r.NtpServers = addrs4(l)
	}
	r.Domain = optStr(get(o, "domain"))
	return r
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
