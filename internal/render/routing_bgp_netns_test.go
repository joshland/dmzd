// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The functional test of the rendered BGP (R-RTG-5, R-RTG-6, R-RTG-7, Q-RTG-1): two real BIRD instances in two network namespaces made inside an
// unprivileged user namespace (no root, no rig). "dut" runs the rendered /etc/bird/dmz-routing.conf; "core" is a plain BIRD fixture (AS 64513)
// that announces three prefixes and wants the default route. The test reads what each side learned.

const nsScript = `
set -e
mount -t tmpfs none /run
ip netns add a; ip netns add b
ip link add va type veth peer name vb
ip link set va netns a; ip link set vb netns b
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n b addr add 10.10.0.2/24 dev vb; ip -n b link set vb up; ip -n b link set lo up
ip netns exec a bird -f -c dut.conf  -s a.ctl >a.log 2>&1 &
ip netns exec b bird -f -c core.conf -s b.ctl >b.log 2>&1 &
for i in $(seq 1 40); do
  if birdc -s a.ctl show protocols dmz_bgp_core0 2>/dev/null | grep -q Established && birdc -s b.ctl show protocols t1 2>/dev/null | grep -q Established; then break; fi
  sleep 0.5
done
sleep 2
birdc -s a.ctl show protocols  >a.protocols 2>&1 || true
birdc -s a.ctl show route table master4 >a.master 2>&1 || true
birdc -s b.ctl show route      >b.routes 2>&1 || true
ip -n a route                  >a.kernel 2>&1 || true
kill %1 %2 2>/dev/null || true
wait 2>/dev/null || true
`

const nsCore = `router id 10.10.0.2;
log stderr all;
protocol device {}
protocol static { ipv4; route 10.200.1.0/24 blackhole; route 10.200.9.0/24 blackhole; route 10.201.0.0/24 blackhole; }
protocol bgp t1 { local 10.10.0.2 as 64513; neighbor 10.10.0.1 as 64512; ipv4 { import all; export all; }; }
`

func nsDUT(routingFile string) string {
	return `router id 10.10.0.1;
log stderr all;
protocol device {}
protocol direct lan_direct { ipv4; interface "va"; }
protocol kernel { ipv4 { import none; export where source = RTS_BGP; }; }
include "` + routingFile + `";
`
}

// bgpNetnsDoc: one neighbor (the fixture) that imports only 10.200.1.0/24 (a filter whose default is reject) and exports only what is connected, the default route originated.
const bgpNetnsDoc = `
schema_version: 2
routing:
  router_id: 10.10.0.1
  bgp:
    enabled: true
    asn: 64512
    neighbors:
      - {name: core0, address: 10.10.0.2, asn: 64513, source: lan0, default_originate: true, import: bgp-in, redistribute: [connected]}
  filters:
    - name: bgp-in
      rules:
        - {match: 10.200.1.0/24, action: accept}
`

func TestRouting_RRTG5_BGPSessionInNetns(t *testing.T) {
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
	dir, err := os.MkdirTemp("", "bgp")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	routing := filepath.Join(dir, "dmz-routing.conf")
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("dmz-routing.conf", bgpFile(t, bgpNetnsDoc))
	write("dut.conf", nsDUT(routing))
	write("core.conf", nsCore)
	write("run.sh", nsScript)
	cmd := exec.Command("timeout", "60", "unshare", "-Urmn", "bash", "run.sh")
	cmd.Dir = dir
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("namespace run: %v\n%s", err, out)
	}
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	dump := func() string {
		return "--- dut protocols\n" + read("a.protocols") + "--- dut master\n" + read("a.master") + "--- dut kernel\n" + read("a.kernel") +
			"--- core routes\n" + read("b.routes") + "--- dut log\n" + read("a.log")
	}
	protocols, master, kernel, core := read("a.protocols"), read("a.master"), read("a.kernel"), read("b.routes")
	if !strings.Contains(protocols, "dmz_bgp_core0") || !strings.Contains(protocols, "Established") {
		t.Fatalf("the session is not Established\n%s", dump())
	}
	// import filter (R-RTG-5): the one prefix the filter accepts reaches the kernel; the other two are refused
	if !strings.Contains(master, "10.200.1.0/24") || !strings.Contains(kernel, "10.200.1.0/24") {
		t.Errorf("the accepted prefix is not installed\n%s", dump())
	}
	for _, bad := range []string{"10.200.9.0/24", "10.201.0.0/24"} {
		if strings.Contains(master, bad) || strings.Contains(kernel, bad) {
			t.Errorf("%s was imported although the filter refuses it\n%s", bad, dump())
		}
	}
	// export (R-RTG-5): redistribute [connected] announces the connected network and nothing else
	if !strings.Contains(core, "10.10.0.0/24") {
		t.Errorf("the connected network was not announced\n%s", dump())
	}
	// default_originate (R-RTG-7): the neighbor receives 0.0.0.0/0, and the default is in no other table: not in the DUT's master table, not in the kernel
	if !strings.Contains(core, "0.0.0.0/0") {
		t.Errorf("the neighbor did not receive the default route\n%s", dump())
	}
	if strings.Contains(master, "0.0.0.0/0") || strings.Contains(kernel, "default") || strings.Contains(kernel, "0.0.0.0/0") {
		t.Errorf("the originated default leaked into the master table or the kernel\n%s", dump())
	}
}
