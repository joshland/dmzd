// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"fmt"
	"net/netip"
)

// dhcpToVIP is the R-DHCP-15 hint: a DHCP packet addressed to a LAN VIP (UDP destination port 67, source port 67 from a relay or 68 from a client). Kea
// listens on the nodes' own addresses and never answers there, so a relay pointed at the VIP leaves its clients without a lease. A relay is a defect, a
// client is told (it falls back to broadcast).
func dhcpToVIP(pkts []Packet, vips []netip.Addr) []Finding {
	if len(vips) == 0 {
		return nil
	}
	isVIP := map[netip.Addr]bool{}
	for _, v := range vips {
		isVIP[v.Unmap()] = true
	}
	var relay, client []string
	for _, p := range pkts {
		if p.Proto != "udp" || p.DstPort != 67 || !isVIP[p.Dst.Unmap()] {
			continue
		}
		switch p.SrcPort {
		case 67:
			relay = append(relay, describe(p))
		case 68:
			client = append(client, describe(p))
		}
	}
	var out []Finding
	if len(relay) > 0 {
		out = append(out, Finding{ID: "dhcp-to-vip", Severity: "defect",
			Summary:  fmt.Sprintf("%d DHCP packet(s) from a relay agent addressed to a LAN VIP", len(relay)),
			Evidence: capEvidence(relay),
			Hint: "A DHCP relay sends to the VIP, which Kea never answers (it listens on the nodes' own addresses): the clients behind the relay get no lease. " +
				"Point the relay's helper addresses at both nodes' own LAN addresses, never at the VIP (R-DHCP-10, R-DHCP-15, alert AL-DHCP-1; `dmzctl doctor` lists the senders)."})
	}
	if len(client) > 0 {
		out = append(out, Finding{ID: "dhcp-to-vip", Severity: "info",
			Summary:  fmt.Sprintf("%d DHCP packet(s) from a client addressed to a LAN VIP", len(client)),
			Evidence: capEvidence(client),
			Hint:     "A client renewing by unicast to the VIP is not answered; it falls back to broadcast at rebinding and gets its lease then (R-DHCP-15). Counted, never raised.",
		})
	}
	return out
}

// inboundNotForwarded is the port forward counterpart of not-forwarded: a flow that came in on a WAN interface and whose source (which destination NAT
// keeps) never shows on a LAN interface. Only a new TCP connection (a bare SYN, captured inbound) is judged: a reply to a LAN-side flow is not one. Only when
// the capture holds a LAN packet at all.
func inboundNotForwarded(pkts []Packet, roles map[string]Role) []Finding {
	lanSrc := map[string]bool{}
	hasLAN := false
	for _, p := range pkts {
		if roles[p.Iface] == LAN {
			hasLAN = true
			lanSrc[p.Proto+"|"+endpoint(p.Src, p.SrcPort)] = true
		}
	}
	if !hasLAN {
		return nil
	}
	var ev []string
	seen := map[string]bool{}
	for _, p := range pkts {
		if roles[p.Iface] != WAN || p.Dir != "in" || p.Proto != "tcp" || p.Flags != "S" || isPrivate(p.Src) || p.Src.IsMulticast() || p.Src.IsLinkLocalUnicast() {
			continue
		}
		k := p.Proto + "|" + endpoint(p.Src, p.SrcPort)
		if !lanSrc[k] && !seen[k] {
			seen[k] = true
			ev = append(ev, describe(p))
		}
	}
	if len(ev) == 0 {
		return nil
	}
	return []Finding{{ID: "inbound-not-forwarded", Severity: "warn",
		Summary:  fmt.Sprintf("%d flow(s) came in on the WAN and were not seen on a LAN interface", len(ev)),
		Evidence: capEvidence(ev),
		Hint: "No port forward (destination NAT) matches, or the forward policy drops it: check the port forwards (R-NAT-1), that the WAN address the sender used is in " +
			"the box's WAN address set (R-NAT-2), and the input and forward counters (`dmzctl doctor`). A destination that is the box itself is handled by the input chain, not forwarded."}}
}
