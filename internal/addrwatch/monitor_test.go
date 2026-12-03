// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/wanmon"
)

// rootWith makes a root with the WAN interface and, when dns is not empty, networkd's lease file for it.
func rootWith(t *testing.T, wan, dns string) string {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sys/class/net", wan), 0o755); err != nil {
		t.Fatal(err)
	}
	if dns != "" {
		_ = os.WriteFile(filepath.Join(root, "sys/class/net", wan, "ifindex"), []byte("3\n"), 0o644)
		_ = os.MkdirAll(filepath.Join(root, "run/systemd/netif/leases"), 0o755)
		_ = os.WriteFile(filepath.Join(root, "run/systemd/netif/leases/3"), []byte("# leases\nADDRESS=198.51.100.140\nDNS="+dns+"\nLIFETIME=3600\n"), 0o644)
	}
	return root
}

// R-ALERT-14: the targets resolve to the gateway, the lease's DNS servers, the public pair and literal addresses; an address named twice is pinged once.
func TestMonitorTargets_RALERT14(t *testing.T) {
	m := example(t, "gateway-ha-shared-wan.yml")
	m.Wan.Monitor = &wanmon.Config{Targets: []string{"gateway", "dhcp_dns", "public", "192.0.2.7", "8.8.8.8"}, Interval: 5 * time.Second, DownAfter: time.Minute}
	f := &apply.FakeRunner{}
	f.On(`^ip -4 route show default dev `+m.Wan.Name+`$`, apply.Result{Stdout: "default via 198.51.100.1 proto dhcp\n"})
	root := rootWith(t, m.Wan.Name, "198.51.100.53 1.1.1.1")
	ts := MonitorTargets(context.Background(), f, root, m)
	var got []string
	for _, x := range ts {
		got = append(got, x.Kind+" "+x.Addr)
	}
	want := []string{"gateway 198.51.100.1", "dhcp_dns 198.51.100.53", "dhcp_dns 1.1.1.1", "public 8.8.8.8", "address 192.0.2.7"}
	if len(got) != len(want) {
		t.Fatalf("targets %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("target %d: %q, want %q", i, got[i], want[i])
		}
	}
}

// R-ALERT-14: with no networkd lease file the DNS servers come from `dhcpcd -U` (a shared-WAN pair's client).
func TestLeaseDNS_RALERT14_FallsBackToDhcpcd(t *testing.T) {
	f := &apply.FakeRunner{}
	f.On(`^dhcpcd -U wan0$`, apply.Result{Stdout: "ip_address='198.51.100.140'\ndomain_name_servers='198.51.100.53 198.51.100.54'\nrouters='198.51.100.1'\n"})
	got := LeaseDNS(context.Background(), f, t.TempDir(), "wan0")
	if len(got) != 2 || got[0] != "198.51.100.53" {
		t.Errorf("dns %v", got)
	}
}

// R-ALERT-14: Monitor pings every target and reads the round trip; a node without the WAN interface is not checked.
func TestMonitor_RALERT14_PingsAndTimes(t *testing.T) {
	m := example(t, "gateway-ha-shared-wan.yml")
	m.Wan.Monitor = &wanmon.Config{Targets: []string{"public"}, Interval: 5 * time.Second, DownAfter: time.Minute}
	f := &apply.FakeRunner{}
	f.On(`^ping -c 1 -W 1 -I `+m.Wan.Name+` 1\.1\.1\.1$`, apply.Result{Stdout: "64 bytes from 1.1.1.1: icmp_seq=1 ttl=57 time=12.5 ms\n"})
	f.On(`^ping -c 1 -W 1 -I `+m.Wan.Name+` 8\.8\.8\.8$`, apply.Result{Err: errExit})
	ts, ok := Monitor(context.Background(), f, rootWith(t, m.Wan.Name, ""), m)
	if !ok || len(ts) != 2 {
		t.Fatalf("%v %v", ts, ok)
	}
	if !ts[0].Up || ts[0].RTT != 12500*time.Microsecond || ts[1].Up {
		t.Errorf("results %+v", ts)
	}
	if _, ok := Monitor(context.Background(), f, t.TempDir(), m); ok {
		t.Error("no WAN interface here: not checked")
	}
	m.Wan.Monitor = nil
	if _, ok := Monitor(context.Background(), f, rootWith(t, m.Wan.Name, ""), m); ok {
		t.Error("off: not checked")
	}
}

// R-ALERT-14: the cache hands out the last round as metrics.
func TestMonitorCache_RALERT14_Samples(t *testing.T) {
	m := example(t, "gateway-ha-shared-wan.yml")
	m.Wan.Monitor = &wanmon.Config{Targets: []string{"192.0.2.7"}, Interval: 2 * time.Second, DownAfter: time.Minute}
	f := &apply.FakeRunner{}
	f.On(`^ping `, apply.Result{Stdout: "64 bytes from 192.0.2.7: icmp_seq=1 ttl=57 time=3.0 ms\n"})
	var c MonitorCache
	root := rootWith(t, m.Wan.Name, "")
	c.Get(f, root, m)
	for i := 0; i < 100 && len(c.Samples()) == 0; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	ss := c.Samples()
	if len(ss) != 2 || ss[0].Name != "dmz_uplink_target_up" || ss[0].Value != 1 || ss[1].Name != "dmz_uplink_target_rtt_seconds" {
		t.Fatalf("samples %+v", ss)
	}
	m.Wan.Monitor = nil
	if _, have := c.Get(f, root, m); have || len(c.Samples()) != 0 {
		t.Error("switched off: the old result goes")
	}
}
