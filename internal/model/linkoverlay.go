// SPDX-License-Identifier: GPL-2.0-only

package model

import (
	"crypto/sha256"
	"net/netip"
	"strconv"
)

// The WireGuard overlay over the link-local HA link (Q-HA-9 layers 2 and 3, docs/dev/design/ha-linklocal.md step 6): one interface on the HA link whose peer
// endpoint is the peer's fe80:: address, and a fixed inner ULA /126 by role for the daemons that cannot use a zoned link-local address. VRRP, the heartbeat
// and conntrackd stay native on the link.

// LinkOverlayPort is the overlay's UDP port (a constant: the HA link is a private segment, so no port choice is needed).
const LinkOverlayPort = 51910

// LinkOverlayIface is the interface name.
const LinkOverlayIface = "wgha0"

// LinkOverlayKeyFile is the copy of the pair key that systemd-networkd reads (0640, group systemd-network; apply makes it from /var/lib/dmz/ha/pair.key).
const LinkOverlayKeyFile = "/etc/dmz/ha/wgha0.key"

// LinkOverlay is the overlay as the config determines it. PeerKey and PeerLL are host state (the pin and the peer's link-local address, written by
// `dmzctl ha pair`); they are never in the config and are filled in by the caller before rendering. Without both the overlay is not made (Q-HA-10: never unpinned).
type LinkOverlay struct {
	Iface    string       `json:"iface"`
	Port     int64        `json:"port"`
	Underlay string       `json:"underlay"` // the HA link device the UDP arrives on
	Prefix   netip.Prefix `json:"prefix"`   // the inner /126
	Self     netip.Addr   `json:"self"`
	Peer     netip.Addr   `json:"peer"`
	PeerKey  string       `json:"peer_key,omitempty"`
	PeerLL   netip.Addr   `json:"peer_ll,omitempty"`
	// Consulted is set by the host-state fill (overlay.Attach): the model was resolved on a host, so "not active" means "not paired" (Q-HA-28). A
	// model nobody filled (the golden harness, a validation) never holds anything back for lack of a pin.
	Consulted bool `json:"-"`
}

// InnerULA derives the pair's inner addresses from the vrid: fd + the first 5 bytes of SHA-256("dmz-ha-overlay/<vrid>") is the /48, the /126 is its
// first subnet, the primary is ::1 and the secondary ::2. Both nodes derive the same prefix from their own config, with no exchange.
func InnerULA(vrid int64, primary bool) (prefix netip.Prefix, self, peer netip.Addr) {
	h := sha256.Sum256([]byte("dmz-ha-overlay/" + strconv.FormatInt(vrid, 10)))
	var b [16]byte
	b[0] = 0xfd
	copy(b[1:6], h[:5])
	b[15] = 1
	one := netip.AddrFrom16(b)
	b[15] = 2
	two := netip.AddrFrom16(b)
	b[15] = 0
	prefix = netip.PrefixFrom(netip.AddrFrom16(b), 126)
	if primary {
		return prefix, one, two
	}
	return prefix, two, one
}

func newLinkOverlay(h *Ha) *LinkOverlay {
	pre, self, peer := InnerULA(h.Vrid, h.IsPrimary())
	return &LinkOverlay{Iface: LinkOverlayIface, Port: LinkOverlayPort, Underlay: h.Link.Name, Prefix: pre, Self: self, Peer: peer}
}

// Active reports whether the overlay is to be made: pinned (key known) and the peer's link-local address known.
func (o *LinkOverlay) Active() bool { return o != nil && o.PeerKey != "" && o.PeerLL.IsValid() }

// Endpoint is the WireGuard endpoint: the peer's link-local address, scoped to the HA link.
func (o *LinkOverlay) Endpoint() string {
	return "[" + o.PeerLL.String() + "%" + o.Underlay + "]:" + strconv.FormatInt(o.Port, 10)
}
