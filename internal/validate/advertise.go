// SPDX-License-Identifier: GPL-2.0-only

package validate

// checkAdvertisePeer is lan.dns.advertise_peer (R-DNSN-6, schema v2): the standby as a backup resolver. DHCP option 6 then lists the VIP and both real
// LAN addresses, so it needs HA, the DNS service on the zone and ha.peer_lan (the peer's own LAN address). Without ha.wan.shared, ha.peer_lan is
// accepted in a v2 document for this purpose and checked here the way the shared-WAN check does.
func (r *run) checkAdvertisePeer() {
	if !has(r.lanDNS, "advertise_peer") {
		return
	}
	if !r.v2() {
		r.err("lan.dns.advertise_peer", "needs schema_version: 2 (R-DNSN-6)")
		return
	}
	v := get(r.lanDNS, "advertise_peer")
	if !isBool(v) {
		r.err("lan.dns.advertise_peer", "must be true or false")
		return
	}
	if !truthy(v) {
		return
	}
	if !r.haOn {
		r.err("lan.dns.advertise_peer", "needs ha enabled (the peer is the other node of the pair)")
		return
	}
	if !truthy(getd(r.lanDNS, "enabled", true)) {
		r.err("lan.dns.advertise_peer", "needs lan.dns.enabled (the zone's clients use this node's DNS service)")
	}
	if !truthy(get(r.ha, "peer_lan")) {
		r.err("lan.dns.advertise_peer", "needs ha.peer_lan (the peer's own LAN address, listed as the second DNS server)")
		return
	}
	if r.haShared { // ha.peer_lan was checked with the shared WAN
		return
	}
	r.checkPeerLan()
}

// checkPeerLan checks ha.peer_lan of a VIP pair (R-DNSN-6, R-FW-50) the way the shared-WAN check does: an address of the LAN, neither this node's nor the VIP.
func (r *run) checkPeerLan() {
	pl, ok := chk(r, "ha.peer_lan", parseIP4(get(r.ha, "peer_lan")))
	if !ok || r.lanAddr == nil {
		return
	}
	if !inNet(r.lanAddr.net, pl) {
		r.err("ha.peer_lan", pl.String()+" is outside the LAN "+r.lanAddr.net.String())
	}
	if pl == r.lanAddr.ip {
		r.err("ha.peer_lan", "same as this node's lan.address (it is the peer's address)")
	}
	if r.vipLan != nil && pl == r.vipLan.ip {
		r.err("ha.peer_lan", "same as ha.vip.lan (it is the peer's own address, not the shared one)")
	}
}
