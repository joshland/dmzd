// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
)

// mwanLab is the standalone example with an uplink wan1 (192.0.2.2/30 via 192.0.2.1), wired to two ISP hosts that each hold the same far server
// 198.51.100.10, so the server's answer ("remote=<addr>") says which uplink a connection used. The router gets by hand what networkd renders
// (R-MWAN-3: the tables, the mark and fallback rules) and what sysctl renders (R-MWAN-4), then the rendered ruleset.
func mwanLab(t *testing.T) (l *lab, isp0, isp1, lan string) {
	l = newLab(t)
	isp0 = l.wire(seg{name: "isp0", rif: "wan0", raddr: "203.0.113.2/29", addrs: []string{"203.0.113.1/29"}, lo: []string{"198.51.100.10/32"}})
	isp1 = l.wire(seg{name: "isp1", rif: "wan1", raddr: "192.0.2.2/30", addrs: []string{"192.0.2.1/30"}, lo: []string{"198.51.100.10/32"}})
	lan = l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24", "10.10.0.10/24"}, via: "10.10.0.1"})
	for _, c := range [][]string{
		{"route", "add", "default", "via", "203.0.113.1", "table", "200"},
		{"route", "add", "default", "via", "192.0.2.1", "table", "201"},
		{"rule", "add", "pref", "100", "lookup", "main", "suppress_prefixlength", "0"},
		{"rule", "add", "pref", "1000", "fwmark", "256", "lookup", "200"},
		{"rule", "add", "pref", "1001", "fwmark", "257", "lookup", "201"},
		{"rule", "add", "pref", "32000", "lookup", "200"},
		{"rule", "add", "pref", "32001", "lookup", "201"},
	} {
		l.run(append([]string{"ip", "-n", l.router}, c...)...)
	}
	l.in(l.router, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/conf/all/src_valid_mark; echo 2 > /proc/sys/net/ipv4/conf/wan0/rp_filter; echo 2 > /proc/sys/net/ipv4/conf/wan1/rp_filter")
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	l.loadDoc(string(b)+"schema_version: 2\nuplinks:\n  - {name: wan1, match: {name: enp9s0}, address: 192.0.2.2/30, gateway: 192.0.2.1}\n", "multi-WAN")
	for _, ns := range []string{isp0, isp1} {
		l.serve(ns, "tcp", "198.51.100.10:80")
	}
	l.serve(lan, "tcp", "10.10.0.10:443")
	return l, isp0, isp1, lan
}

// pick rewrites mwan_pick as the selector does (R-MWAN-7): one transaction.
func (l *lab) pick(mark string) {
	l.t.Helper()
	cmd := exec.Command("ip", "netns", "exec", l.router, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader("flush chain inet dmz mwan_pick\nadd rule inet dmz mwan_pick ct mark set " + mark + "\n")
	if out, err := cmd.CombinedOutput(); err != nil {
		l.t.Fatalf("pick %s: %v\n%s", mark, err, out)
	}
}

// TestNetns_RMWAN5_PickInboundAndOwnAddress: the rendered ruleset loads beside two uplinks; a new LAN connection leaves by the member mwan_pick names
// and is masqueraded to that member's address; a connection that arrives on a member is answered through it whatever the pick (a port forward on
// each); a socket bound to a member's address leaves by that member; an unbound socket of the box stays on the wan while its pin holds and, once the
// selector has taken the pin out, leaves by the pick with that member's address.
func TestNetns_RMWAN5_PickInboundAndOwnAddress(t *testing.T) {
	l, isp0, isp1, lan := mwanLab(t)
	t.Run("rendered pick: the wan", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
		expect(t, "lan -> internet by wan0", saw, err, true, "remote=203.0.113.2")
	})
	t.Run("inbound on the uplink stays on it", func(t *testing.T) {
		saw, err := l.probe(isp1, "tcp", "198.51.100.10", "192.0.2.2:443")
		expect(t, "isp1 -> port forward on wan1 while the pick is wan0", saw, err, true, "remote=198.51.100.10")
	})
	t.Run("the box's own address", func(t *testing.T) {
		saw, err := l.probe(l.router, "tcp", "192.0.2.2", "198.51.100.10:80")
		expect(t, "box from 192.0.2.2 leaves by wan1", saw, err, true, "remote=192.0.2.2")
	})
	l.pick("0x101")
	t.Run("pick the uplink", func(t *testing.T) {
		saw, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
		expect(t, "lan -> internet by wan1", saw, err, true, "remote=192.0.2.2")
	})
	t.Run("the wan's pin holds while it is up", func(t *testing.T) {
		// the rendered mwan_own pins wan0's address: the first route lookup gives an unbound socket that address, so it stays on wan0
		saw, err := l.probe(l.router, "tcp", "0.0.0.0", "198.51.100.10:80")
		expect(t, "box unbound -> internet by wan0 (pinned)", saw, err, true, "remote=203.0.113.2")
	})
	t.Run("the box's own connection follows the pick while the wan is down", func(t *testing.T) {
		// R-MWAN-7: the selector writes the chains without wan0's pin; R-MWAN-5: the connection leaves by wan1 masqueraded to wan1's address
		cmd := exec.Command("ip", "netns", "exec", l.router, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(mwansel.Chains{Pick: "ct mark set 0x101", Own: []string{mwan.OwnRule("wan1", "192.0.2.2", 0x101)}}.Script())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the selector's chains: %v\n%s", err, out)
		}
		saw, err := l.probe(l.router, "tcp", "0.0.0.0", "198.51.100.10:80")
		expect(t, "box unbound -> internet by wan1", saw, err, true, "remote=192.0.2.2")
		saw, err = l.probe(l.router, "tcp", "192.0.2.2", "198.51.100.10:80")
		expect(t, "box from wan1's address -> by wan1, unchanged", saw, err, true, "remote=192.0.2.2")
	})
	t.Run("inbound on the wan stays on it", func(t *testing.T) {
		saw, err := l.probe(isp0, "tcp", "198.51.100.10", "203.0.113.2:443")
		expect(t, "isp0 -> port forward on wan0 while the pick is wan1", saw, err, true, "remote=198.51.100.10")
	})
	t.Run("a tier of two shares by client", func(t *testing.T) {
		cmd := exec.Command("ip", "netns", "exec", l.router, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader("flush chain inet dmz mwan_pick\nadd rule inet dmz mwan_pick " +
			mwan.PickRule([]mwan.Member{{Name: "wan0", Tier: 1, Mark: 0x100}, {Name: "wan1", Tier: 1, Mark: 0x101}}, "test") + "\n")
		if out, err := cmd.CombinedOutput(); err != nil {
			if strings.Contains(string(out), "No such file or directory") && os.Getenv(envRequire) != "1" {
				// the rule parsed; the kernel has no nft_hash (a user namespace cannot load a module, and this kernel's module directory may be gone)
				l.pick("0x101")
				t.Skipf("nft_hash cannot be loaded here: %s", strings.TrimSpace(string(out)))
			}
			t.Fatalf("the hash pick does not load: %v\n%s", err, out)
		}
		first, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
		if err != nil {
			t.Fatal(err)
		}
		for i := 0; i < 3; i++ { // one client's new connections stay on one member
			saw, err := l.probe(lan, "tcp", "10.10.0.50", "198.51.100.10:80")
			expect(t, "the same client again", saw, err, true, first)
		}
		l.pick("0x101")
	})
	t.Run("control: without the inbound mark the reply leaves by the wan", func(t *testing.T) {
		saw, err := l.probe(isp1, "tcp", "198.51.100.10", "192.0.2.2:443")
		expect(t, "isp1 -> wan1 with the marks", saw, err, true, "remote=198.51.100.10")
		l.in(l.router, "nft", "flush", "chain", "inet", "dmz", "mwan_pre")
		_, err = l.probe(isp1, "tcp", "198.51.100.10", "192.0.2.2:443")
		expect(t, "isp1 -> wan1 unmarked: the answer takes table 200 and never reaches isp1", "", err, false, "")
	})
	t.Run("the wan's table is empty: the box's own connection finds the uplink", func(t *testing.T) {
		// R-MWAN-3: networkd removes a DHCP lease's routes with the carrier; the first lookup falls through to rule 32001 and table 201
		cmd := exec.Command("ip", "netns", "exec", l.router, "nft", "-f", "-")
		cmd.Stdin = strings.NewReader(mwansel.Chains{Pick: "ct mark set 0x101", Own: []string{mwan.OwnRule("wan1", "192.0.2.2", 0x101)}}.Script())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the selector's chains: %v\n%s", err, out)
		}
		l.run("ip", "-n", l.router, "route", "del", "default", "table", "200")
		saw, err := l.probe(l.router, "tcp", "0.0.0.0", "198.51.100.10:80")
		expect(t, "box unbound, table 200 empty -> by wan1", saw, err, true, "remote=192.0.2.2")
	})
}

// TestNetns_RMWAN6_ProbeAndGateway: the in-process probe, bound to a member and carrying its mark, reaches the member's gateway and a server beyond it
// through the member's own table while the main table has no default route; the gateway of a member's table is read over netlink; a cut link answers
// nothing.
func TestNetns_RMWAN6_ProbeAndGateway(t *testing.T) {
	l, _, isp1, _ := mwanLab(t)
	run := func(mode string, args ...string) (string, error) {
		out, err := l.helper(l.router, mode, args...).CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := run("mwan-gw", "201"); err != nil || out != "192.0.2.1" {
		t.Fatalf("table 201 gateway: %q %v", out, err)
	}
	if out, err := run("mwan-probe", "wan1", "257", "192.0.2.1"); err != nil {
		t.Errorf("the uplink's gateway: %s", out)
	}
	if out, err := run("mwan-probe", "wan1", "257", "198.51.100.10"); err != nil {
		t.Errorf("a server beyond the uplink: %s", out)
	}
	if out, err := run("mwan-probe", "wan0", "256", "198.51.100.10"); err != nil {
		t.Errorf("a server beyond the wan: %s", out)
	}
	l.run("ip", "-n", isp1, "link", "set", "eth0", "down")
	if out, err := run("mwan-probe", "wan1", "257", "198.51.100.10"); err == nil {
		t.Errorf("the uplink is cut but the probe was answered: %s", out)
	}
}
