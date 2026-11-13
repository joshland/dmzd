// SPDX-License-Identifier: GPL-2.0-only

// Package overlay fills the host state of the link-local overlay into a resolved model (Q-HA-9 layers 2 and 3): the peer's pinned key and its
// link-local address. The model itself is config only; without a pin the overlay stays inactive and nothing is rendered for it (Q-HA-10).
package overlay

import (
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Attach reads this node's pair key and the pin and activates m.Ha.Overlay when KeyBearingAllowed says so: a pin (ha.peer_key wins over the stored one) that
// equals the key the stored pin was made with, a link-local address, and this node's own pair key. rp maps an absolute path under the root.
func Attach(m *model.Model, rp func(string) string) {
	if m == nil || m.Ha == nil || m.Ha.Overlay == nil {
		return
	}
	if rp == nil {
		rp = func(p string) string { return p }
	}
	m.Ha.Overlay.Consulted = true // Q-HA-28: from here "not active" means "not paired"
	if _, _, err := pairing.LoadKey(rp(paths.HAPairKey)); err != nil {
		return
	}
	stored := pairing.LoadPin(rp(paths.HAPeerPin))
	if stored == nil || stored.LL == "" {
		return
	}
	pin := pairing.EffectivePin(m.Ha.PeerKey, stored)
	if !pairing.KeyBearingAllowed(pin, stored.Peer) {
		return
	}
	ll, err := netip.ParseAddr(strings.SplitN(stored.LL, "%", 2)[0])
	if err != nil || !ll.Is6() || !ll.IsLinkLocalUnicast() {
		return
	}
	m.Ha.Overlay.PeerKey, m.Ha.Overlay.PeerLL = pin, ll
}
