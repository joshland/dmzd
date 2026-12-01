// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"os/exec"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
)

// natLeak reads the R-NAT-8 counter of the loaded ruleset.
func (l *lab) natLeak() float64 {
	l.t.Helper()
	var doc struct {
		Nftables []struct {
			Counter *struct {
				Packets float64 `json:"packets"`
			} `json:"counter"`
		} `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(l.in(l.router, "nft", "-j", "list", "counter", "inet", "dmz", natleak.Counter)), &doc); err != nil {
		l.t.Fatal(err)
	}
	for _, e := range doc.Nftables {
		if e.Counter != nil {
			return e.Counter.Packets
		}
	}
	l.t.Fatal("no nat_leak counter in the loaded ruleset")
	return 0
}

// TestNetns_RNAT8_RNAT9_AnEntryWithoutNATNeverLeavesAndIsHealed loads the standalone example (lan0 10.10.0.1/24, wan0 203.0.113.2, masquerade) into a router
// and sends real UDP from a LAN host to a server behind the ISP, which answers whoever it sees (the ISP routes 10.10.0.0/24 back to the router, so a leaked
// private source would be answered: the leak is visible). A conntrack entry without NAT is put into the kernel as conntrackd's commit does (`conntrack -I`,
// no NAT; report-84):
//   - its next packet is dropped after NAT and counted by nat_leak; nothing reaches the server (R-NAT-8);
//   - the control: a new flow from another port is masqueraded (the server sees 203.0.113.2) and is not counted;
//   - the self-heal selects exactly that entry (the route to the server is wan0), deletes it, and leaves the NATed entry alone; the flow's next packet
//     creates a fresh entry and is masqueraded (R-NAT-9);
//   - the control for the guard: another injected entry, with the nat_guard chain deleted, reaches the server with the private source: the guard is what
//     stopped it, and the injected entry is really without NAT.
func TestNetns_RNAT8_RNAT9_AnEntryWithoutNATNeverLeavesAndIsHealed(t *testing.T) {
	l := newLab(t)
	if _, err := exec.LookPath("conntrack"); err != nil {
		if os.Getenv(envRequire) == "1" {
			t.Fatal("conntrack (conntrack-tools) is not installed")
		}
		t.Skip("conntrack (conntrack-tools) is not installed")
	}
	wan := l.wire(isp("10.10.0.0/24 via 203.0.113.2"))
	lan := l.wire(seg{name: "lan", rif: "lan0", raddr: "10.10.0.1/24", addrs: []string{"10.10.0.50/24"}, via: "10.10.0.1"})
	l.run("ip", "-n", l.router, "route", "add", "default", "via", "203.0.113.1")
	l.loadExample("../../reference/examples/gateway-standalone.yml")
	l.serve(wan, "udp", "198.51.100.10:5300")
	const server = "198.51.100.10:5300"
	inject := func(sport string) {
		t.Helper()
		l.in(l.router, "conntrack", "-I", "-p", "udp", "-s", "10.10.0.50", "-d", "198.51.100.10", "--sport", sport, "--dport", "5300", "-t", "60")
	}

	saw, err := l.udpFrom(lan, "10.10.0.50", "4001", server, true)
	expect(t, "a new flow is masqueraded", saw, err, true, "remote=203.0.113.2")
	if n := l.natLeak(); n != 0 {
		t.Fatalf("a NATed flow was counted as a leak: %v", n)
	}

	inject("4000")
	saw, err = l.udpFrom(lan, "10.10.0.50", "4000", server, true)
	expect(t, "the flow of an entry without NAT", saw, err, false, "")
	if n := l.natLeak(); n != 1 {
		t.Errorf("nat_leak %v, want 1", n)
	}

	run := func(ctx context.Context, argv ...string) (string, error) {
		if argv[0] == "logger" { // the sandbox has no journal
			return "", nil
		}
		out, err := exec.CommandContext(ctx, "ip", append([]string{"netns", "exec", l.router}, argv...)...).CombinedOutput()
		if err != nil {
			return "", errors.New(strings.TrimSpace(string(out)))
		}
		return string(out), nil
	}
	scope := natleak.Scope{Wan: "wan0", Nets: []netip.Prefix{netip.MustParsePrefix("10.10.0.0/24")}}
	r, err := natleak.Heal(context.Background(), run, scope, "test")
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Found) != 1 || r.Found[0].String() != "udp 10.10.0.50:4000 -> 198.51.100.10:5300" || r.Deleted != 1 || len(r.Failed) != 0 {
		t.Fatalf("heal: %+v", r)
	}
	table := l.in(l.router, "conntrack", "-L", "-p", "udp")
	if !strings.Contains(table, "sport=4001") {
		t.Errorf("the NATed entry was deleted:\n%s", table)
	}
	saw, err = l.udpFrom(lan, "10.10.0.50", "4000", server, true)
	expect(t, "the healed flow is masqueraded", saw, err, true, "remote=203.0.113.2")
	if n := l.natLeak(); n != 1 {
		t.Errorf("nat_leak %v after the heal, want still 1", n)
	}
	if r, _ := natleak.Find(context.Background(), run, scope); len(r.Found) != 0 {
		t.Errorf("after the heal: %+v", r.Found)
	}

	inject("4002")
	l.in(l.router, "nft", "delete", "chain", "inet", "dmz", "nat_guard")
	saw, err = l.udpFrom(lan, "10.10.0.50", "4002", server, true)
	expect(t, "without the guard the entry without NAT leaks (the control)", saw, err, true, "remote=10.10.0.50")
}
