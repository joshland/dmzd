// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func example(t *testing.T, name string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/" + name)
	if err != nil {
		t.Fatal(err)
	}
	d, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(d)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// locked is a FakeRunner safe for the concurrent probes.
type locked struct {
	mu sync.Mutex
	f  *apply.FakeRunner
}

func (l *locked) Run(ctx context.Context, c apply.Cmd) apply.Result {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Run(ctx, c)
}

const addrsWithLease = `[{"ifname":"lan0","addr_info":[{"family":"inet","local":"10.20.0.1","scope":"global"}]},
 {"ifname":"wan0","addr_info":[{"family":"inet","local":"198.51.100.140","scope":"global"}]}]`
const addrsNoLease = `[{"ifname":"lan0","addr_info":[{"family":"inet","local":"10.20.0.1","scope":"global"}]},{"ifname":"wan0","addr_info":[]}]`

// R-ALERT-10: who should hold the DHCP WAN. A static WAN is not checked; on a shared WAN only the MASTER, and the client is dhcpcd-wan.
func TestLease_RALERT10_WhoShouldHoldIt(t *testing.T) {
	ctx := context.Background()
	shared := example(t, "gateway-ha-shared-wan.yml")
	if _, ok := Lease(ctx, &apply.FakeRunner{}, t.TempDir(), example(t, "gateway-standalone.yml")); ok {
		t.Error("a static WAN is not AL-WAN-2's")
	}
	for _, tc := range []struct {
		name, state, addrs string
		holder, lease      bool
	}{
		{"MASTER without a lease", "MASTER", addrsNoLease, true, false},
		{"MASTER with its lease", "MASTER", addrsWithLease, true, true},
		{"BACKUP stands by", "BACKUP", addrsNoLease, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			if err := os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755); err != nil {
				t.Fatal(err)
			}
			_ = os.WriteFile(filepath.Join(root, "run/dmz/ha.state"), []byte(tc.state+"\n"), 0o644)
			run := &apply.FakeRunner{}
			run.On(`^ip -j -4 addr show$`, apply.Result{Stdout: tc.addrs})
			run.On(`^systemctl is-active dhcpcd-wan.service$`, apply.Result{Stdout: "inactive\n"})
			f, ok := Lease(ctx, run, root, shared)
			if !ok || f.Holder != tc.holder || f.Lease != tc.lease || f.Wan != "wan0" || f.Client != "dhcpcd-wan is inactive" {
				t.Errorf("%+v %v", f, ok)
			}
		})
	}
	// standalone with a DHCP WAN: always the holder
	sa := example(t, "gateway-ha-shared-wan.yml")
	sa.Ha = nil
	run := &apply.FakeRunner{}
	run.On(`^ip -j -4 addr show$`, apply.Result{Stdout: addrsNoLease})
	if f, ok := Lease(ctx, run, t.TempDir(), sa); !ok || !f.Holder || f.Lease || !strings.Contains(f.Client, "networkd") {
		t.Errorf("standalone: %+v %v", f, ok)
	}
}

// R-ALERT-11: every held address on the WAN and the LAN is probed with arping -D; an answer from another MAC is a duplicate, from the peer's MAC it says so.
func TestDuplicates_RALERT11_ArpingAndThePeer(t *testing.T) {
	m := example(t, "gateway-ha-shared-wan.yml")
	f := &apply.FakeRunner{}
	f.On(`^ip -j -4 addr show$`, apply.Result{Stdout: addrsWithLease})
	peer := m.Ha.Shared.PeerLan.String()
	f.On(`^ip -j neigh show$`, apply.Result{Stdout: `[{"dst":"` + peer + `","dev":"lan0","lladdr":"52:54:00:BB:00:02","state":["REACHABLE"]}]`})
	f.On(`^arping -D -c 2 -w 3 -I lan0 10.20.0.1$`, apply.Result{Stdout: "ARPING 10.20.0.1 from 0.0.0.0 lan0\nUnicast reply from 10.20.0.1 [52:54:00:BB:00:02]  0.612ms\nSent 2 probes\n",
		Err: errExit})
	f.On(`^arping -D -c 2 -w 3 -I wan0 198.51.100.140$`, apply.Result{Stdout: "ARPING 198.51.100.140 from 0.0.0.0 wan0\nSent 2 probes (2 broadcast(s))\nReceived 0 response(s)\n"})
	ds := Duplicates(context.Background(), &locked{f: f}, m)
	if len(ds) != 1 || ds[0].Addr != "10.20.0.1" || ds[0].Iface != "lan0" || ds[0].MAC != "52:54:00:bb:00:02" || !ds[0].Peer {
		t.Fatalf("%+v", ds)
	}
	if len(f.Ran("arping")) != 2 {
		t.Errorf("probes: %v", f.Ran("arping"))
	}
}

var errExit = &exitErr{}

type exitErr struct{}

func (*exitErr) Error() string { return "exit status 1" }

// R-ALERT-13: the gateway ping of an HA node; no rule on a node without a pair, or without a WAN default route (a shared-WAN standby).
func TestGateway_RALERT13_PingsTheGatewayOfAnHANode(t *testing.T) {
	ha := example(t, "gateway-ha-shared-wan.yml")
	route := `^ip -4 route show default dev ` + ha.Wan.Name + `$`
	f := &apply.FakeRunner{}
	f.On(route, apply.Result{Stdout: "default via 198.51.100.1 proto dhcp src 198.51.100.140 metric 100\n"})
	f.On(`^ping -c 1 -W 1 -I `+ha.Wan.Name+` 198.51.100.1$`, apply.Result{Err: errExit})
	g, ok := Gateway(context.Background(), f, ha)
	if !ok || g.Up || g.Gateway != "198.51.100.1" {
		t.Fatalf("silent gateway: %+v %v", g, ok)
	}
	f2 := &apply.FakeRunner{}
	f2.On(route, apply.Result{Stdout: "default via 198.51.100.1 proto dhcp\n"})
	if g, ok := Gateway(context.Background(), f2, ha); !ok || !g.Up {
		t.Errorf("answering gateway: %+v %v", g, ok)
	}
	f3 := &apply.FakeRunner{} // no default route on the WAN: the standby
	if _, ok := Gateway(context.Background(), f3, ha); ok || len(f3.Ran("ping")) != 0 {
		t.Errorf("no route must not ping: %v", f3.Log)
	}
	if _, ok := Gateway(context.Background(), f, example(t, "gateway-standalone.yml")); ok {
		t.Error("a node outside a pair is not checked")
	}
}
