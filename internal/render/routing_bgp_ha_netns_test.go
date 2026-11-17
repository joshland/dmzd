// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// R-RTG-8 (Q-RTG-1 H2), functional: three real BIRD instances in unprivileged namespaces on one L2: "a" (the primary) and "b" (the secondary) run the
// rendered routing file and both peer with "core" (AS 64513). Both announce the connected LAN with the VIP as the next hop. The core prefers the MASTER:
// the standby's path carries the prepends. A role swap (the role files rewritten the way the gate script does, then `birdc configure`) moves the
// preference to the other node and **no session restarts** (the "Since" time of every established session is the same afterwards).

const haNsScript = `
set -e
mount -t tmpfs none /run
ip netns add a; ip netns add b; ip netns add c
ip link add va type veth peer name vca; ip link set va netns a; ip link set vca netns c
ip link add vb type veth peer name vcb; ip link set vb netns b; ip link set vcb netns c
ip -n c link add br0 type bridge; ip -n c link set vca master br0; ip -n c link set vcb master br0
ip -n c addr add 10.10.0.3/24 dev br0
for l in vca vcb br0 lo; do ip -n c link set $l up; done
ip -n a addr add 10.10.0.1/24 dev va; ip -n a link set va up; ip -n a link set lo up
ip -n b addr add 10.10.0.2/24 dev vb; ip -n b link set vb up; ip -n b link set lo up
ip netns exec a bird -f -c a.conf -s a.ctl >a.log 2>&1 &
ip netns exec b bird -f -c b.conf -s b.ctl >b.log 2>&1 &
ip netns exec c bird -f -c c.conf -s c.ctl >c.log 2>&1 &
for i in $(seq 1 60); do
  if birdc -s c.ctl show protocols pa 2>/dev/null | grep -q Established && birdc -s c.ctl show protocols pb 2>/dev/null | grep -q Established; then break; fi
  sleep 0.5
done
sleep 2
birdc -s c.ctl show route 10.10.0.0/24 all > before.route 2>&1 || true
birdc -s c.ctl show protocols pa > before.pa 2>&1 || true
birdc -s c.ctl show protocols pb > before.pb 2>&1 || true
# the role swap, as the gate script does it: an atomic role file, then a reload
printf 'define DMZ_STANDBY = true;\n'  > a.role.new && mv a.role.new a.role
printf 'define DMZ_STANDBY = false;\n' > b.role.new && mv b.role.new b.role
birdc -s a.ctl configure > a.configure 2>&1 || true
birdc -s b.ctl configure > b.configure 2>&1 || true
sleep 3
birdc -s c.ctl show route 10.10.0.0/24 all > after.route 2>&1 || true
birdc -s c.ctl show protocols pa > after.pa 2>&1 || true
birdc -s c.ctl show protocols pb > after.pb 2>&1 || true
birdc -s a.ctl show protocols > a.protocols 2>&1 || true
kill %1 %2 %3 2>/dev/null || true
wait 2>/dev/null || true
`

func haNode(routing, roleFile, localAddr string) string {
	return "router id " + localAddr + ";\nlog stderr all;\nprotocol device {}\nprotocol direct lan_direct { ipv4; interface \"v*\"; }\ninclude \"" + roleFile + "\";\n" + routing
}

func TestRouting_RRTG8_StandbyPreferenceInNetns(t *testing.T) {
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
	p := haBGPPlan(t, "primary")
	routing := strings.ReplaceAll(p.File(birdRouting).Content, `include "`+birdRole+`";`, "") // the node file includes the role file itself, above
	dir, err := os.MkdirTemp("", "h2")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("a.role", p.File(birdRole).Content) // primary: standby = false
	write("b.role", "define DMZ_STANDBY = true;\n")
	write("a.conf", haNode(routing, "a.role", "10.10.0.1"))
	write("b.conf", haNode(strings.ReplaceAll(routing, "local 10.10.0.1 as", "local 10.10.0.2 as"), "b.role", "10.10.0.2"))
	write("c.conf", `router id 10.10.0.3;
log stderr all;
protocol device {}
protocol bgp pa { local 10.10.0.3 as 64513; neighbor 10.10.0.1 as 64512; ipv4 { import all; export none; }; }
protocol bgp pb { local 10.10.0.3 as 64513; neighbor 10.10.0.2 as 64512; ipv4 { import all; export none; }; }
`)
	write("run.sh", haNsScript)
	cmd := exec.Command("timeout", "90", "unshare", "-Urmn", "bash", "run.sh")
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
		return "--- before\n" + read("before.route") + "--- after\n" + read("after.route") + "--- pa\n" + read("after.pa") + "--- pb\n" + read("after.pb") +
			"--- a configure\n" + read("a.configure") + "--- a log\n" + read("a.log")
	}
	best := func(route string) string { // the neighbor the best (starred) route came from, and its AS path (BIRD 3 prints bgp_path)
		lines := strings.Split(route, "\n")
		star := regexp.MustCompile(`unicast \[(\w+) [^\]]*\] \*`)
		for i, l := range lines {
			if m := star.FindStringSubmatch(l); m != nil {
				for _, n := range lines[i+1:] {
					if strings.Contains(n, "unicast [") {
						break
					}
					if k := strings.Index(n, "bgp_path:"); k >= 0 {
						return m[1] + " via path " + strings.TrimSpace(n[k+len("bgp_path:"):])
					}
				}
			}
		}
		return ""
	}
	// before the swap: the primary (a, standby=false) is preferred: its path is the short one; the standby's carries the prepends
	b := read("before.route")
	if !strings.Contains(b, "10.10.0.254") {
		t.Errorf("the VIP is not the next hop\n%s", dump())
	}
	if got := best(b); !strings.HasPrefix(got, "pa ") || strings.Count(got, "64512") != 1 {
		t.Errorf("before the swap the best path is %q, want the primary's (pa, one AS)\n%s", got, dump())
	}
	if !strings.Contains(b, "64512 64512 64512 64512") { // the standby's path: the AS once plus three prepends
		t.Errorf("the standby's path does not carry the three prepends\n%s", dump())
	}
	// after the swap: the other node is preferred
	if got := best(read("after.route")); !strings.HasPrefix(got, "pb ") || strings.Count(got, "64512") != 1 {
		t.Errorf("after the swap the best path is %q, want pb\n%s", got, dump())
	}
	// no session restarted: the Established "Since" time is unchanged
	since := regexp.MustCompile(`(?m)^p[ab]\s+BGP\s+---\s+up\s+(\S+)\s+Established`)
	for _, pr := range []string{"pa", "pb"} {
		s0, s1 := since.FindStringSubmatch(read("before."+pr)), since.FindStringSubmatch(read("after."+pr))
		if s0 == nil || s1 == nil || s0[1] != s1[1] {
			t.Errorf("session %s restarted or is not Established: before %v after %v\n%s", pr, s0, s1, dump())
		}
	}
}
