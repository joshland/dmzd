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

// report-167: an IPv6 address on a plain interface (or a dummy) turns IPv6 on: the sysctl file does not disable it and the input chain has neighbour
// discovery. Before, a box whose only IPv6 was there had net.ipv6.conf.all.disable_ipv6 = 1 and no ND rule, so the address was dead.
func TestNetwork_Report167_InterfaceIPv6TurnsIPv6On(t *testing.T) {
	r := Render(routingModel(t, "schema_version: 2\ninterfaces:\n  - {name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: ['2001:db8:20::1/64']}\n"))
	var sys, fw string
	for _, f := range r.Files {
		switch {
		case strings.HasSuffix(f.Path, "sysctl.d/90-dmz.conf") || strings.Contains(f.Path, "sysctl") && strings.HasSuffix(f.Path, ".conf"):
			sys += f.Content
		case f.Path == "/etc/dmz/nftables.nft":
			fw = f.Content
		}
	}
	if !strings.Contains(sys, "net.ipv6.conf.all.disable_ipv6 = 0") || strings.Contains(sys, "net.ipv6.conf.all.disable_ipv6 = 1") {
		t.Errorf("IPv6 is still disabled by sysctl:\n%s", sys)
	}
	if !strings.Contains(fw, "nd-neighbor-solicit, nd-neighbor-advert") {
		t.Error("the input chain has no neighbour discovery")
	}
}
