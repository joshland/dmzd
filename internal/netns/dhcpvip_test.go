// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// counters reads the R-DHCP-15 counters and sender sets of a loaded ruleset, through the parsers the daemon's metrics use.
func (l *lab) dhcpVIP(ns string) (relay, client float64, senders []metrics.DHCPVIPSender) {
	l.t.Helper()
	out := l.in(ns, "nft", "-j", "list", "ruleset")
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Name    string  `json:"name"`
				Packets float64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(out), &doc); err != nil {
		l.t.Fatal(err)
	}
	for _, e := range doc.Nftables {
		if c := e.Counter; c != nil {
			switch c.Name {
			case "dhcp_relay_to_vip":
				relay = c.Packets
			case "dhcp_client_to_vip":
				client = c.Packets
			}
		}
	}
	return relay, client, metrics.ParseDHCPVIPSenders(out)
}

func (l *lab) udpFrom(ns, src, sport, dst string, wait bool) (string, error) {
	args := []string{src, sport, dst}
	if wait {
		args = append(args, "wait")
	}
	out, err := l.helper(ns, "udp-from", args...).CombinedOutput()
	if err != nil {
		return "", &probeError{strings.TrimSpace(string(out))}
	}
	return strings.TrimSpace(string(out)), nil
}

type probeError struct{ s string }

func (e *probeError) Error() string { return e.s }

// TestNetns_RDHCP15_UnicastToTheVIPIsCountedNeverJudged loads the rendered ruleset of an HA example with DHCP (gateway-ha-6in4: lan0 10.20.0.2/24, VIP
// 10.20.0.1) into the node that holds the VIP and sends it real datagrams from a LAN host. A relay's unicast to the VIP (udp 67 -> 67) counts as a relay and
// names the sender; a client's unicast (68 -> 67) counts as a client; DHCP broadcast to 255.255.255.255 and to the subnet broadcast, and unicast to the
// node's own address, never count; the counted datagram is still delivered and answered (the rule never drops). A second node loaded with the same ruleset
// but without the VIP (the standby) receives a frame for the VIP and counts nothing: only the holder's input path sees unicast to the VIP.
func TestNetns_RDHCP15_UnicastToTheVIPIsCountedNeverJudged(t *testing.T) {
	l := newLab(t)
	l.wire(isp())
	host := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.20.0.2/24", addrs: []string{"10.20.0.50/24"}, via: "10.20.0.2"})
	l.run("ip", "-n", l.router, "addr", "add", "10.20.0.1/24", "dev", "lan0") // the VIP, as keepalived adds it on the active node
	l.loadExample("../../reference/examples/gateway-ha-6in4.yml")
	l.serve(l.router, "udp", "0.0.0.0:67") // stands in for Kea: answers whatever reaches port 67

	count := func(wantRelay, wantClient float64, what string) {
		t.Helper()
		r, c, _ := l.dhcpVIP(l.router)
		if r != wantRelay || c != wantClient {
			t.Fatalf("%s: relay %v client %v, want relay %v client %v", what, r, c, wantRelay, wantClient)
		}
	}
	count(0, 0, "nothing sent")
	for _, b := range []struct{ sport, dst string }{
		{"68", "255.255.255.255:67"}, {"67", "255.255.255.255:67"}, {"68", "10.20.0.255:67"}, {"67", "10.20.0.255:67"},
		{"67", "10.20.0.2:67"}, {"68", "10.20.0.2:67"}, // the node's own address: what a relay should name
	} {
		if _, err := l.udpFrom(host, "10.20.0.50", b.sport, b.dst, false); err != nil {
			t.Fatalf("send %s -> %s: %v", b.sport, b.dst, err)
		}
	}
	count(0, 0, "broadcast and unicast to the node's own address")

	saw, err := l.udpFrom(host, "10.20.0.50", "67", "10.20.0.1:67", true)
	expect(t, "relay unicast to the VIP is still delivered", saw, err, true, "remote=10.20.0.50")
	count(1, 0, "a relay's unicast to the VIP")
	saw, err = l.udpFrom(host, "10.20.0.50", "68", "10.20.0.1:67", true)
	expect(t, "client unicast to the VIP is still delivered", saw, err, true, "remote=10.20.0.50")
	count(1, 1, "a client's unicast to the VIP")
	_, _, senders := l.dhcpVIP(l.router)
	if want := []metrics.DHCPVIPSender{{Kind: "relay", Sender: "10.20.0.50"}, {Kind: "client", Sender: "10.20.0.50"}}; !slices.Equal(senders, want) {
		t.Errorf("senders %v, want %v", senders, want)
	}

	// the standby: same ruleset, no VIP; the host is steered to it for the VIP by a static neighbour entry
	standby := l.ns("standby")
	l.mk(standby)
	l.run("ip", "-n", standby, "link", "add", "lan0", "type", "veth", "peer", "name", "eth1", "netns", host)
	l.run("ip", "-n", standby, "addr", "add", "10.20.0.3/24", "dev", "lan0")
	l.run("ip", "-n", standby, "link", "set", "lan0", "up")
	l.run("ip", "-n", host, "link", "set", "eth1", "up")
	mac := strings.Fields(l.in(standby, "cat", "/sys/class/net/lan0/address"))[0]
	l.run("ip", "-n", host, "route", "add", "10.20.0.1/32", "dev", "eth1")
	l.run("ip", "-n", host, "neigh", "add", "10.20.0.1", "lladdr", mac, "dev", "eth1", "nud", "permanent")
	saved := l.router
	l.router = standby
	l.loadExample("../../reference/examples/gateway-ha-6in4.yml")
	l.router = saved
	rx := func() string {
		return strings.TrimSpace(l.in(standby, "cat", "/sys/class/net/lan0/statistics/rx_packets"))
	}
	before := rx()
	for _, sport := range []string{"67", "68"} {
		if _, err := l.udpFrom(host, "10.20.0.50", sport, "10.20.0.1:67", false); err != nil {
			t.Fatal(err)
		}
	}
	if r, c, s := l.dhcpVIP(standby); r != 0 || c != 0 || len(s) != 0 {
		t.Errorf("the standby counted unicast to a VIP it does not hold: relay %v client %v senders %v", r, c, s)
	}
	if after := rx(); atoi(after) < atoi(before)+2 { // the control: the frames did reach the standby
		t.Errorf("the standby received %s -> %s packets: the frames for the VIP did not reach it, the check above proves nothing", before, after)
	}
}
