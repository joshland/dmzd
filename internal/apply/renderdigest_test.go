// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"net/netip"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// TestRenderedDigest_RAPPLY51_StableOnAPairedNode: on a paired node the extras carry the link-local overlay by pointer; two renders of the same document
// must give the same digest (the pointer's address once went into it, so every plan of a paired node was stale at its apply), and a different overlay
// a different one.
func TestRenderedDigest_RAPPLY51_StableOnAPairedNode(t *testing.T) {
	ov := func(peer string) *model.LinkOverlay {
		return &model.LinkOverlay{Iface: "wgha0", Port: 51910, Underlay: "ha0", PeerKey: peer, Self: netip.MustParseAddr("fd00::1")}
	}
	in := func(o *model.LinkOverlay) Input {
		return Input{Plan: &plan.Plan{}, Extras: Extras{LinkOverlay: o, LinkOverlayKey: "/var/lib/dmz/ha/pair.key"}}
	}
	a, b := renderedDigest(in(ov("k1")), "2.0.36"), renderedDigest(in(ov("k1")), "2.0.36")
	if a != b {
		t.Fatal("the same render gives two digests")
	}
	if c := renderedDigest(in(ov("k2")), "2.0.36"); c == a {
		t.Error("another overlay peer gives the same digest")
	}
}
