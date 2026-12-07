// SPDX-License-Identifier: GPL-2.0-only

package capture

import (
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

// TestParse_RAI12_DHCPLines: tcpdump decodes UDP 67 and 68 as BOOTP/DHCP; such a line is still a UDP packet with both ports (R-DHCP-15 needs it).
func TestParse_RAI12_DHCPLines(t *testing.T) {
	p, ok := ParseLine("1700000000.1 IP 10.99.0.1.67 > 10.20.0.254.67: BOOTP/DHCP, Request from aa:bb:cc:dd:ee:01, length 300", "lan0", "in")
	if !ok || p.Proto != "udp" || p.SrcPort != 67 || p.DstPort != 67 || p.Length != 300 || p.Dst != netip.MustParseAddr("10.20.0.254") {
		t.Errorf("%+v ok=%v", p, ok)
	}
}

// TestAnalyse_RAI12_DHCPToVIP: DHCP addressed to a LAN VIP is the R-DHCP-15 hint: a relay is a defect that names the fix (the nodes' own addresses,
// AL-DHCP-1), a client is information; the same packet to another address, and a box without VIPs, say nothing.
func TestAnalyse_RAI12_DHCPToVIP(t *testing.T) {
	vip := addrs("10.20.0.254")
	relay := pk("lan0", "in", "udp", "10.99.0.1", 67, "10.20.0.254", 67, "", "")
	client := pk("lan0", "in", "udp", "10.20.0.150", 68, "10.20.0.254", 67, "", "")
	other := pk("lan0", "in", "udp", "10.99.0.1", 67, "10.20.0.2", 67, "", "")
	for _, tt := range []struct {
		name string
		pkts []Packet
		vips []netip.Addr
		want []string
		hint string
	}{
		{"relay to the VIP", []Packet{relay}, vip, []string{"dhcp-to-vip:defect"}, "AL-DHCP-1"},
		{"client to the VIP", []Packet{client}, vip, []string{"dhcp-to-vip:info"}, "broadcast"},
		{"both", []Packet{client, relay}, vip, []string{"dhcp-to-vip:defect", "dhcp-to-vip:info"}, "R-DHCP-15"},
		{"to the node's own address", []Packet{other}, vip, nil, ""},
		{"no VIPs (no HA)", []Packet{relay}, nil, nil, ""},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := AnalyseCtx(tt.pkts, Context{Roles: roles, VIPs: tt.vips})
			if g := ids(got); !reflect.DeepEqual(g, tt.want) {
				t.Fatalf("findings %v, want %v", g, tt.want)
			}
			if tt.hint != "" && !strings.Contains(got[0].Hint+got[len(got)-1].Hint, tt.hint) {
				t.Errorf("hint lacks %q: %v", tt.hint, got)
			}
		})
	}
}

// TestAnalyse_RAI12_InboundNotForwarded: a new TCP connection that came in on the WAN and never shows on a LAN interface points at the port forward
// (R-NAT-1, R-NAT-2); a reply, a forwarded connection and a WAN-only capture are not findings.
func TestAnalyse_RAI12_InboundNotForwarded(t *testing.T) {
	syn := pk("wan0", "in", "tcp", "198.51.100.7", 50000, "203.0.113.2", 8080, "S", "")
	lan := pk("lan0", "out", "tcp", "198.51.100.7", 50000, "10.0.0.5", 80, "S", "")
	lanOut := pk("lan0", "in", "tcp", "10.0.0.5", 40000, "93.184.216.34", 443, "S", "")
	for _, tt := range []struct {
		name string
		pkts []Packet
		want []string
	}{
		{"no port forward", []Packet{syn, pk("lan0", "in", "udp", "10.0.0.5", 1, "10.0.0.1", 53, "", "")}, []string{"inbound-not-forwarded:warn"}},
		{"forwarded (DNAT keeps the source)", []Packet{syn, lan}, nil},
		{"WAN only: cannot say", []Packet{syn}, nil},
		{"a SYN-ACK is a reply", []Packet{pk("wan0", "in", "tcp", "93.184.216.34", 443, "203.0.113.2", 40000, "S.", ""), lanOut}, nil},
		{"direction unknown is not judged", []Packet{pk("wan0", "", "tcp", "198.51.100.7", 50000, "203.0.113.2", 8080, "S", ""), lanOut}, nil},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var f []Finding
			for _, x := range AnalyseCtx(tt.pkts, Context{Roles: roles}) {
				if x.ID == "inbound-not-forwarded" {
					f = append(f, x)
				}
			}
			if g := ids(f); !reflect.DeepEqual(g, tt.want) {
				t.Fatalf("findings %v, want %v", g, tt.want)
			}
			if len(f) > 0 && !strings.Contains(f[0].Hint, "R-NAT-1") {
				t.Errorf("hint: %s", f[0].Hint)
			}
		})
	}
}
