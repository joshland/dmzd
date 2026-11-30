// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// DHCPVIPAddresses says, for each LAN VIP of a served zone, the addresses a relay should name instead: this node's own and the peer's (R-DHCP-10,
// Q-DHCP-4). The peer's is named when the document gives it (ha.peer_lan); otherwise the text says where to find it.
func DHCPVIPAddresses(vips []model.DhcpVip) string {
	var parts []string
	for _, v := range vips {
		own := "this node's own address on " + v.Dev
		if v.Own.IsValid() {
			own = v.Own.String() + " (this node)"
		}
		peer := "the peer's own address on " + v.Dev
		if v.Peer.IsValid() {
			peer = v.Peer.String() + " (the peer)"
		}
		parts = append(parts, fmt.Sprintf("for %s: %s and %s", v.VIP, own, peer))
	}
	return strings.Join(parts, "; ")
}

// DHCPToVIP is AL-DHCP-1 (R-DHCP-15): a host sent DHCP by unicast to a LAN VIP in the last hour (the firewall's sender sets, dmz_dhcp_to_vip_sender). Kea
// listens on the nodes' own addresses and never answers there, so a relay pointed at the VIP leaves its clients without a lease (R-DHCP-10, Q-DHCP-4).
// One condition per sender, named with its kind; it clears an hour after the sender's last packet, when the set entry expires. Only the node holding the
// VIP receives such a packet, so only it raises the alert. addrs is DHCPVIPAddresses of the model.
func DHCPToVIP(addrs string) Rule {
	return func(cur, _ *metrics.Snapshot) []Cond {
		var out []Cond
		for _, s := range cur.Samples {
			if s.Name != "dmz_dhcp_to_vip_sender" || s.Value == 0 {
				continue
			}
			sender, kind := label(s, "sender"), label(s, "kind")
			var why string
			if kind == "relay" {
				why = fmt.Sprintf("the DHCP relay %s sends to the VIP, which Kea never answers: the clients behind it get no lease and lose theirs at renewal. "+
					"Point the relay's helper addresses at the nodes' own addresses (%s), never the VIP (R-DHCP-10)", sender, addrs)
			} else {
				why = fmt.Sprintf("the DHCP client %s sends to the VIP by unicast, which Kea never answers: it renews only by broadcast at rebinding. "+
					"A server set by hand on the client should be the nodes' own addresses (%s), never the VIP (R-DHCP-10)", sender, addrs)
			}
			out = append(out, Cond{ID: "AL-DHCP-1", Subject: sender + " (" + kind + ")", Class: Problem, Severity: "critical", Req: "R-DHCP-15", Reason: why})
		}
		return out
	}
}
