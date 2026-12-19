// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"
)

// ifDoc is the standalone example (WAN wan0, LAN lan0) in schema 2 with a plain interface ens21 (two addresses, a route) and one on a declared link.
func ifDoc(t *testing.T, extra string) map[string][]byte {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	return renderDoc(t, string(b)+"schema_version: 2\n"+extra+"interfaces:\n"+
		"  - {name: ens21, match: {mac: 'aa:bb:cc:dd:ee:05'}, addresses: [10.20.0.1/24, '2001:db8:20::1/64'], routes: [{to: 10.30.0.0/16, via: 10.20.0.254}]}\n")
}

// TestNetwork_RNET17_PlainInterfaceFiles: a plain interface gets a .link that names its NIC and a .network with exactly its addresses and routes, no
// DHCP, no router advertisements, no link-local address, configured without carrier and never holding the boot.
func TestNetwork_RNET17_PlainInterfaceFiles(t *testing.T) {
	f := ifDoc(t, "")
	for name, want := range map[string]string{
		"10-dmz-if-ens21.link": "# dmzd (interface ens21).\n[Match]\nMACAddress=aa:bb:cc:dd:ee:05\nType=!vlan bridge bond\n\n[Link]\nName=ens21\n",
		"10-dmz-if-ens21.network": "# dmzd (interface ens21).\n[Match]\nName=ens21\n\n[Network]\nAddress=10.20.0.1/24\nAddress=2001:db8:20::1/64\n" +
			"DHCP=no\nIPv6AcceptRA=no\nLinkLocalAddressing=no\nConfigureWithoutCarrier=yes\n\n[Route]\nDestination=10.30.0.0/16\nGateway=10.20.0.254\n\n" +
			"[Link]\nRequiredForOnline=no\n",
	} {
		if got := string(f["etc__systemd__network__"+name]); got != want {
			t.Errorf("%s:\n%s\nwant:\n%s", name, got, want)
		}
	}
}

// TestFirewall_RFW51_PlainInterfaceIsClosed: no rule of the ruleset or of the hold names a plain interface or admits traffic from it by exclusion: the
// LAN side rules name lan0, and the hold's ssh rule for hold_ssh: lan leaves it out.
func TestFirewall_RFW51_PlainInterfaceIsClosed(t *testing.T) {
	f := ifDoc(t, "")
	nft := string(f["etc__dmz__nftables.nft"])
	for _, l := range strings.Split(nft, "\n") {
		if strings.Contains(l, "accept") && (strings.Contains(l, "ens21") || strings.Contains(l, "iifname !=")) {
			t.Errorf("the ruleset admits the plain interface: %s", strings.TrimSpace(l))
		}
	}
	hold := string(f["etc__dmz__nftables.hold"])
	if hold == "" {
		t.Fatal("no hold rendered")
	}
	if !strings.Contains(hold, `iifname != { "wan0", "ens21" } ip saddr {`) {
		t.Errorf("the hold's ssh rule does not leave out ens21:\n%s", hold)
	}
}
