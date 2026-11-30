// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"net/netip"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func senderSample(kind, sender string) metrics.Sample {
	return metrics.Sample{Name: "dmz_dhcp_to_vip_sender", Value: 1, Labels: []metrics.Label{{K: "kind", V: kind}, {K: "sender", V: sender}}}
}

// TestDHCPToVIP_RDHCP15_NamesTheSenderAndTheNodes: a relay that sent to the VIP raises AL-DHCP-1 (critical, at once) naming the relay, both nodes' own
// addresses and the fix; a client raises nothing (it falls back to broadcast); no sender (the standby, or a relay pointed right) raises nothing.
func TestDHCPToVIP_RDHCP15_NamesTheSenderAndTheNodes(t *testing.T) {
	addrs := DHCPVIPAddresses([]model.DhcpVip{{Zone: "lan", Dev: "lan0", VIP: netip.MustParseAddr("10.20.0.1"), Own: netip.MustParseAddr("10.20.0.2"), Peer: netip.MustParseAddr("10.20.0.3")}})
	if addrs != "for 10.20.0.1: 10.20.0.2 (this node) and 10.20.0.3 (the peer)" {
		t.Errorf("addresses: %q", addrs)
	}
	rule := DHCPToVIP(addrs)
	if c := rule(&metrics.Snapshot{}, nil); len(c) != 0 {
		t.Errorf("no sender: %+v", c)
	}
	c := rule(&metrics.Snapshot{Samples: []metrics.Sample{senderSample("relay", "10.99.0.1"), senderSample("client", "10.20.0.150")}}, nil)
	if len(c) != 1 {
		t.Fatalf("a relay and a client must raise one condition, the relay's: %+v", c)
	}
	for _, x := range c {
		if x.ID != "AL-DHCP-1" || x.Severity != "critical" || x.Class != Problem || x.For != 0 || x.Req != "R-DHCP-15" {
			t.Errorf("%+v", x)
		}
		if !strings.Contains(x.Reason, "10.20.0.2 (this node) and 10.20.0.3 (the peer)") || !strings.Contains(x.Reason, "never the VIP") {
			t.Errorf("reason: %s", x.Reason)
		}
	}
	if c[0].Subject != "10.99.0.1 (relay)" || !strings.Contains(c[0].Reason, "the DHCP relay 10.99.0.1") || !strings.Contains(c[0].Reason, "helper addresses") {
		t.Errorf("relay: %+v", c[0])
	}
	if c := rule(&metrics.Snapshot{Samples: []metrics.Sample{senderSample("client", "10.20.0.150")}}, nil); len(c) != 0 {
		t.Errorf("a client alone raises nothing: %+v", c)
	}
	// without ha.peer_lan the peer's address is described, not invented
	if a := DHCPVIPAddresses([]model.DhcpVip{{Dev: "lan0", VIP: netip.MustParseAddr("10.20.0.1"), Own: netip.MustParseAddr("10.20.0.2")}}); !strings.Contains(a, "the peer's own address on lan0") {
		t.Errorf("no peer_lan: %q", a)
	}
}
