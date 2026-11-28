// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"
)

// ip -j -d addr show of a box with: wan0 and lan0 (named), eth9 (lan0's MAC, not renamed yet), ens21 (spare, no address), ens22 (spare, a DHCP address
// from a foreign file), ens23 (a bond member), wg0 (virtual), lo.
const unusedIPAddr = `[
 {"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"local":"127.0.0.1","scope":"host"}]},
 {"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:dd:ee:01","addr_info":[{"local":"203.0.113.2","scope":"global"}]},
 {"ifname":"lan0","link_type":"ether","address":"aa:bb:cc:dd:ee:02","addr_info":[]},
 {"ifname":"eth9","link_type":"ether","address":"AA:BB:CC:DD:EE:03","addr_info":[]},
 {"ifname":"ens21","link_type":"ether","address":"aa:bb:cc:dd:ee:21","addr_info":[{"local":"fe80::1","scope":"link"}]},
 {"ifname":"ens22","link_type":"ether","address":"aa:bb:cc:dd:ee:22","addr_info":[{"local":"192.0.2.50","scope":"global"}]},
 {"ifname":"ens23","link_type":"ether","address":"aa:bb:cc:dd:ee:23","master":"bond0","addr_info":[]},
 {"ifname":"wg0","link_type":"none","linkinfo":{"info_kind":"wireguard"},"addr_info":[]}
]`

// the link-name preflight (R-APPLY-21) sees the configured names
const unusedIPLink = `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01"},{"ifname":"lan0","address":"aa:bb:cc:dd:ee:02"},{"ifname":"lan1","address":"aa:bb:cc:dd:ee:03"}]`

var unusedExtras = Extras{Links: []Link{{Name: "wan0", Mac: "aa:bb:cc:dd:ee:01"}, {Name: "lan0", Mac: "aa:bb:cc:dd:ee:02"}, {Name: "lan1", Mac: "aa:bb:cc:dd:ee:03"}}}

// R-NET-13, Q-NET-7: every physical ethernet NIC the configuration does not name gets a file in front of any catch-all .network file that only says
// RequiredForOnline=no, so the boot never waits for it. A NIC the configuration names (by name or by MAC, before its rename), a bond or bridge member and
// a virtual link get none; a NIC that holds a global address is left alone and reported (something else uses it, perhaps the admin's session).
func TestUnusedNICs_RNET13_OnlyIdleUnnamedNICsGetTheFile(t *testing.T) {
	e, fsys, run := newEnv(t, stub(), unusedExtras, nil)
	run.On(`^ip -j -d addr show$`, Result{Stdout: unusedIPAddr})
	run.On(`^ip -j link show$`, Result{Stdout: unusedIPLink})
	var out strings.Builder
	e.Out = &out
	apply(t, e)
	b, err := fsys.ReadFile(UnusedNICPrefix + "ens21.network")
	if err != nil {
		t.Fatalf("no file for the spare ens21: %v", err)
	}
	if string(b) != UnusedNICFile("ens21") || !strings.Contains(string(b), "Name=ens21\n") || !strings.Contains(string(b), "RequiredForOnline=no\n") || !strings.Contains(string(b), "Unmanaged=yes\n") {
		t.Errorf("ens21:\n%s", b)
	}
	for _, n := range []string{"wan0", "lan0", "eth9", "ens22", "ens23", "wg0", "lo"} {
		if _, err := fsys.ReadFile(UnusedNICPrefix + n + ".network"); err == nil {
			t.Errorf("%s got an unused-NIC file", n)
		}
	}
	if !strings.Contains(out.String(), "ERROR (non-fatal): ens22 is not in the configuration but holds 192.0.2.50") || !strings.Contains(out.String(), "AL-NET-8") {
		t.Errorf("the NIC outside dmzd's control is not a non-fatal error:\n%s", out.String())
	}
	if run.Index("networkctl reload") < 0 {
		t.Error("networkd is not reloaded after the new file")
	}
}

// R-NET-13: the engine owns the files, so a NIC that the configuration now names loses its file; a --tags run that does not look at the network keeps them.
func TestUnusedNICs_RNET13_FilesFollowTheConfiguration(t *testing.T) {
	e, fsys, run := newEnv(t, stub(), unusedExtras, nil)
	fsys.Put(UnusedNICPrefix+"lan0.network", UnusedNICFile("lan0"), 0o644)
	fsys.Put(UnusedNICPrefix+"ens21.network", UnusedNICFile("ens21"), 0o644)
	run.On(`^ip -j -d addr show$`, Result{Stdout: unusedIPAddr})
	run.On(`^ip -j link show$`, Result{Stdout: unusedIPLink})
	apply(t, e)
	if _, err := fsys.ReadFile(UnusedNICPrefix + "lan0.network"); err == nil {
		t.Error("lan0 is in the configuration now, but keeps its unused-NIC file")
	}
	if _, err := fsys.ReadFile(UnusedNICPrefix + "ens21.network"); err != nil {
		t.Error("ens21's file went")
	}

	e2, fsys2, run2 := newEnv(t, stub(), unusedExtras, func(o *Options) { o.Tags = []string{"dhcp"} })
	fsys2.Put(UnusedNICPrefix+"ens21.network", UnusedNICFile("ens21"), 0o644)
	run2.On(`^ip -j link show$`, Result{Stdout: unusedIPLink})
	apply(t, e2)
	if _, err := fsys2.ReadFile(UnusedNICPrefix + "ens21.network"); err != nil {
		t.Error("a --tags dhcp run removed an unused-NIC file it never looked at")
	}
	if run2.Index("ip -j -d addr show") >= 0 {
		t.Error("a --tags dhcp run looked at the NICs")
	}
}

// R-NET-13: planning does not change the caller's plan, so a plan and the apply of the same input do not add the file twice.
func TestUnusedNICs_RNET13_PlanLeavesTheInputAlone(t *testing.T) {
	m, _, run, _ := newMgr(t)
	run.On(`^ip -j -d addr show$`, Result{Stdout: unusedIPAddr})
	run.On(`^ip -j link show$`, Result{Stdout: unusedIPLink})
	in := Input{Plan: stub(), Extras: unusedExtras}
	n := len(in.Plan.Files)
	cp := m.Plan(context.Background(), in, "doc")
	if len(in.Plan.Files) != n {
		t.Fatalf("the input plan grew from %d to %d files", n, len(in.Plan.Files))
	}
	found := false
	for _, f := range cp.Files {
		if f.Path == UnusedNICPrefix+"ens21.network" {
			found = true
		}
	}
	if !found {
		t.Errorf("the plan does not show the unused-NIC file: %v", cp.Files)
	}
}

// R-NET-13 (run 955): a NIC the previous configuration used (hostb's HA link, from 10-dmz-ha.network) still holds dmzd's own address when a configuration
// that does not name it is applied. It is unused, not outside: it gets the file at once, its old file goes, the address is flushed after the networkd
// reload, and the next apply changes nothing.
func TestUnusedNICs_RNET13_ANICDmzdUsedBeforeIsReleasedInOneApply(t *testing.T) {
	const withOld = `[{"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:dd:ee:01","addr_info":[]},
 {"ifname":"ens20","link_type":"ether","address":"aa:bb:cc:dd:ee:20","addr_info":[{"local":"10.254.0.2","scope":"global"}]},
 {"ifname":"ens22","link_type":"ether","address":"aa:bb:cc:dd:ee:22","addr_info":[{"local":"192.0.2.50","scope":"global"}]}]`
	const flushed = `[{"ifname":"wan0","link_type":"ether","address":"aa:bb:cc:dd:ee:01","addr_info":[]},
 {"ifname":"ens20","link_type":"ether","address":"aa:bb:cc:dd:ee:20","addr_info":[]},
 {"ifname":"ens22","link_type":"ether","address":"aa:bb:cc:dd:ee:22","addr_info":[{"local":"192.0.2.50","scope":"global"}]}]`
	x := Extras{Links: []Link{{Name: "wan0", Mac: "aa:bb:cc:dd:ee:01"}}}
	link := `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01"}]`

	e, fsys, run := newEnv(t, stub(), x, nil)
	fsys.Put("/etc/systemd/network/10-dmz-ha.network", "[Match]\nName=ens20\n\n[Network]\nAddress=10.254.0.2/30\n", 0o644)
	run.On(`^ip -j -d addr show$`, Result{Stdout: withOld})
	run.On(`^ip -j link show$`, Result{Stdout: link})
	var out strings.Builder
	e.Out = &out
	r := apply(t, e)
	if _, err := fsys.ReadFile(UnusedNICPrefix + "ens20.network"); err != nil {
		t.Fatalf("ens20, released by the new configuration, got no unused-NIC file: %v\n%s", err, out.String())
	}
	if _, err := fsys.ReadFile("/etc/systemd/network/10-dmz-ha.network"); err == nil {
		t.Error("the previous configuration's file for ens20 stayed")
	}
	for _, nf := range r.NonFatal {
		if strings.Contains(nf, "ens20") {
			t.Errorf("ens20 holds dmzd's own address, but was reported outside dmzd's control: %s", nf)
		}
	}
	if !strings.Contains(strings.Join(r.NonFatal, "\n"), "ens22") {
		t.Errorf("ens22 (a foreign address) is no longer reported: %v", r.NonFatal)
	}
	fl, rl := run.Index("ip addr flush dev ens20 scope global"), run.Index("networkctl reload")
	if fl < 0 || rl < 0 || fl < rl {
		t.Errorf("ens20's old address is not flushed after the networkd reload (flush %d, reload %d)", fl, rl)
	}
	if run.Index("ip addr flush dev ens22") >= 0 {
		t.Error("a NIC outside dmzd's control was flushed")
	}

	e2, _, run2 := newEnvOn(t, fsys, stub(), x, nil)
	run2.On(`^ip -j -d addr show$`, Result{Stdout: flushed})
	run2.On(`^ip -j link show$`, Result{Stdout: link})
	r2 := apply(t, e2)
	for _, f := range r2.Files { // services: the fake runner reports none active, so each apply starts them; the files are what run 955 saw change
		t.Errorf("the second apply is not idempotent: %s %s", f.Action, f.Path)
	}
	if run2.Index("ip addr flush") >= 0 {
		t.Error("the second apply flushed a NIC again")
	}
}
