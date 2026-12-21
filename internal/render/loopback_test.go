// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// Q-NET-12, R-NET-17: a dummy interface is a .netdev dmzd creates and a .network with its addresses; no .link (there is no NIC to match), no LLDP.
func TestNetwork_QNET12_DummyInterfaceFiles(t *testing.T) {
	r := Render(routingModel(t, loopbackDoc))
	nd := r.File("/etc/systemd/network/10-dmz-if-lo1.netdev")
	nw := r.File("/etc/systemd/network/10-dmz-if-lo1.network")
	if nd == nil || nw == nil {
		t.Fatal("no .netdev or .network for the dummy lo1")
	}
	if !strings.Contains(nd.Content, "[NetDev]\nName=lo1\nKind=dummy\n") {
		t.Errorf(".netdev:\n%s", nd.Content)
	}
	if !strings.Contains(nw.Content, "[Match]\nName=lo1\n") || !strings.Contains(nw.Content, "Address=10.255.0.1/32\n") || strings.Contains(nw.Content, "LLDP") {
		t.Errorf(".network:\n%s", nw.Content)
	}
	if r.File("/etc/systemd/network/10-dmz-if-lo1.link") != nil {
		t.Error("a dummy has no NIC: no .link file")
	}
}
