// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Q-NET-12: a loopback address as a dummy interface (R-NET-17 `kind: dummy`) and a BGP session sourced from it, as a field pair's eBGP peers
// expect. The DUT holds 10.255.0.1/32 on the dummy lo1 and speaks to its directly connected neighbour from that address; the neighbour (a plain
// BIRD) peers with the loopback over a static route, as its routers do on the other side.

const loopbackDoc = `
schema_version: 2
interfaces:
  - {name: lo1, kind: dummy, addresses: [10.255.0.1/32]}
routing:
  router_id: 10.255.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, source: lo1, redistribute: [connected]}
`

const loopbackScript = `
set -e
mount -t tmpfs none /run
ip netns add a; ip netns add b
ip link add va type veth peer name vb
ip link set va netns a; ip link set vb netns b
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n a link add lo1 type dummy; ip -n a addr add 10.255.0.1/32 dev lo1; ip -n a link set lo1 up
ip -n b addr add 10.10.0.2/24 dev vb; ip -n b link set vb up; ip -n b link set lo up
ip -n b route add 10.255.0.1/32 via 10.10.0.1
ip netns exec a bird -f -c dut.conf  -s a.ctl >a.log 2>&1 &
ip netns exec b bird -f -c core.conf -s b.ctl >b.log 2>&1 &
for i in $(seq 1 40); do
  if birdc -s a.ctl show protocols dmzbgp_core0 2>/dev/null | grep -q Established; then break; fi
  sleep 0.5
done
sleep 1
birdc -s a.ctl show protocols all dmzbgp_core0 >a.protocols 2>&1 || true
birdc -s b.ctl show protocols all t1 >b.protocols 2>&1 || true
kill %1 %2 2>/dev/null || true
wait 2>/dev/null || true
`

const loopbackCore = `router id 10.10.0.2;
log stderr all;
protocol device {}
protocol bgp t1 { local 10.10.0.2 as 64513; neighbor 10.255.0.1 as 64512; multihop 2; ipv4 { import all; export none; }; }
`

func TestNetns_QNET12_BGPFromADummyLoopback(t *testing.T) {
	if testing.Short() {
		t.Skip("functional test: skipped with -short")
	}
	for _, bin := range []string{"bird", "birdc", "ip", "unshare", "mount"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s is not installed", bin)
		}
	}
	if err := exec.Command("unshare", "-Urmn", "true").Run(); err != nil {
		t.Skip("unprivileged user and network namespaces are not available")
	}
	routingConf := bgpFile(t, loopbackDoc)
	if !strings.Contains(routingConf, "    local 10.255.0.1 as 64512;") {
		t.Fatalf("source: lo1 is not the dummy's address:\n%s", routingConf)
	}
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("dmz-routing.conf", routingConf)
	write("dut.conf", nsDUT(filepath.Join(dir, "dmz-routing.conf")))
	write("core.conf", loopbackCore)
	write("run.sh", loopbackScript)
	cmd := exec.Command("timeout", "60", "unshare", "-Urmn", "bash", "run.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace run: %v\n%s", err, out)
	}
	a, _ := os.ReadFile(filepath.Join(dir, "a.protocols"))
	b, _ := os.ReadFile(filepath.Join(dir, "b.protocols"))
	lg, _ := os.ReadFile(filepath.Join(dir, "a.log"))
	if !strings.Contains(string(a), "Established") || !strings.Contains(string(b), "Established") {
		t.Fatalf("the session from the loopback is not Established\n--- dut\n%s--- core\n%s--- dut log\n%s", a, b, lg)
	}
	if !strings.Contains(string(a), "Source address:   10.255.0.1") {
		t.Errorf("the session's source is not the loopback\n%s", a)
	}
}
