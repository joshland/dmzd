// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"net/netip"
	"strconv"
)

// Admin is the admin overlay (schema v2, docs/dev/design/overlay-api-v2.md S1): one WireGuard interface per path, each a /112 inside the pair's unique-local /64.
type Admin struct {
	Port      int64        `json:"port"`
	Prefix    netip.Prefix `json:"prefix"`
	Paths     []AdminPath  `json:"paths"`
	PeerKey   string       `json:"peer_key"` // empty: no peer yet (the interface exists so that its public key can be read and exchanged)
	NodeIndex int          `json:"node_index"`
	PeerAPI   *PeerAPI     `json:"peer_api,omitempty"` // how this node reaches the peer's API (config sync); nil without a peer
}

// PeerAPI is the peer's API as seen over the overlay.
type PeerAPI struct {
	URL        string `json:"url"` // https://[peer overlay address of the first path]:port
	TokenFile  string `json:"token_file"`
	CertSHA256 string `json:"cert_sha256"`
}

// AdminPath is one overlay interface.
type AdminPath struct {
	Name     string      `json:"name"`     // lan or ha
	Iface    string      `json:"iface"`    // wgadm-lan, wgadm-ha
	Port     int64       `json:"port"`     // UDP listen port: the overlay port plus the path's index
	Self     netip.Addr  `json:"self"`     // this node's overlay address
	Peer     netip.Addr  `json:"peer"`     // the other node's overlay address
	Endpoint *netip.Addr `json:"endpoint"` // the peer's IPv4 address on this path; nil without a peer
	Underlay string      `json:"underlay"` // the device the overlay's UDP arrives on
}

// AdminKeyFile is the node's admin overlay private key, its overlay identity: every path's interface reads it (R-OVL-2, Q-OVL-1). Written by apply, never
// regenerated, removed or rolled back; its public key is AdminPubFile.
const AdminKeyFile = "/etc/dmz/admin/overlay.key"

// AdminPubFile is the public key beside AdminKeyFile: the value the peer's admin.peer.public_key holds.
const AdminPubFile = "/etc/dmz/admin/overlay.pub"

// AdminLegacyKeyFile is the lan path's own key from before Q-OVL-1 (one key per path). A node that has it and no AdminKeyFile adopts it as its node key
// (R-OVL-2), so a pair linked with the lan path keeps its identity; the old file is left in place.
const AdminLegacyKeyFile = "/etc/dmz/admin/wgadm-lan.key"

// KeyFile is the private key the path's interface reads: the node's one overlay key, the same for every path (R-OVL-2, Q-OVL-1).
func (p AdminPath) KeyFile() string { return AdminKeyFile }

// Bits is the prefix length of each path's subnet.
const AdminPathBits = 112

// adminAddr builds the address of node (1 for the primary, 2 for the secondary) on path index idx: the pair's /64, hextet 7 = idx, hextet 8 = node.
func adminAddr(prefix netip.Prefix, idx, node int) netip.Addr {
	b := prefix.Addr().As16()
	b[13] = byte(idx)
	b[15] = byte(node)
	return netip.AddrFrom16(b)
}

// AdminAddr is the overlay address of node (1 the primary, 2 the secondary) on the path named name (lan or ha) of the admin prefix: what
// resolveAdmin gives a path's Self, for a tool that needs it before the section is written (R-CLI-84, the API certificate's names, R-API-19).
func AdminAddr(prefix netip.Prefix, name string, node int) netip.Addr {
	idx := 0
	if name == "ha" {
		idx = 1
	}
	return adminAddr(prefix, idx, node)
}

func resolveAdmin(cfg dict, ha *Ha, lan *Lan) *Admin {
	a, ok := get(cfg, "admin").(dict)
	if !ok || !truthy(get(a, "enabled")) {
		return nil
	}
	node, peerNode := 1, 2
	if ha != nil && !ha.IsPrimary() {
		node, peerNode = 2, 1
	}
	out := &Admin{Port: i64(getd(a, "port", int64(51900))), Prefix: must(netip.ParsePrefix(str(get(a, "prefix")))), NodeIndex: node}
	var eps dict
	if p, ok := get(a, "peer").(dict); ok {
		out.PeerKey = str(get(p, "public_key"))
		eps, _ = get(p, "endpoints").(dict)
	}
	names := []any{"lan"}
	if l, ok := get(a, "paths").([]any); ok {
		names = l
	}
	for _, n := range names {
		name := str(n)
		idx := 0
		under := lan.Name
		if name == "ha" {
			idx, under = 1, ha.Link.Name
		}
		p := AdminPath{Name: name, Iface: "wgadm-" + name, Port: out.Port + int64(idx), Underlay: under,
			Self: adminAddr(out.Prefix, idx, node), Peer: adminAddr(out.Prefix, idx, peerNode)}
		if eps != nil {
			e := ip4(get(eps, name))
			p.Endpoint = &e
		}
		out.Paths = append(out.Paths, p)
	}
	if p, ok := get(a, "peer").(dict); ok && len(out.Paths) > 0 {
		port := i64(getd(p, "api_port", int64(8443)))
		out.PeerAPI = &PeerAPI{URL: "https://[" + out.Paths[0].Peer.String() + "]:" + strconv.FormatInt(port, 10),
			TokenFile: str(getd(p, "api_token_file", "/etc/dmz/peer/api.token")), CertSHA256: str(getd(p, "api_cert_sha256", ""))}
	}
	return out
}

// String is a short form for messages.
func (p AdminPath) String() string {
	return p.Iface + " " + p.Self.String() + "/" + strconv.Itoa(AdminPathBits)
}
