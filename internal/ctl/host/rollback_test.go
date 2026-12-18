// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

const (
	liveAddrs = `[
 {"ifname":"lo","link_type":"loopback","address":"00:00:00:00:00:00","addr_info":[{"family":"inet","local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
 {"ifname":"enp1s0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[
   {"family":"inet","local":"203.0.113.2","prefixlen":29,"scope":"global"},
   {"family":"inet6","local":"2001:db8::2","prefixlen":64,"scope":"global"},
   {"family":"inet6","local":"fe80::1","prefixlen":64,"scope":"link"}]},
 {"ifname":"enp2s0","link_type":"ether","address":"aa:bb:cc:00:00:02","addr_info":[]},
 {"ifname":"enp3s0","link_type":"ether","address":"aa:bb:cc:00:00:03","addr_info":[{"family":"inet","local":"10.0.0.5","prefixlen":24,"scope":"global","dynamic":true}]},
 {"ifname":"docker0","link_type":"ether","address":"02:42:00:00:00:01","addr_info":[{"family":"inet","local":"172.17.0.1","prefixlen":16,"scope":"global"}]}
]`
	liveRoutes4 = `[
 {"dst":"default","gateway":"203.0.113.1","dev":"enp1s0","protocol":"static"},
 {"dst":"203.0.113.0/29","dev":"enp1s0","protocol":"kernel"},
 {"dst":"10.9.0.0/16","gateway":"203.0.113.7","dev":"enp1s0","protocol":"boot"},
 {"dst":"10.0.0.0/24","dev":"enp3s0","protocol":"dhcp"},
 {"dst":"10.77.0.0/16","gateway":"10.0.0.1","dev":"enp3s0","protocol":"static"}
]`
	liveRoutes6 = `[{"dst":"default","gateway":"2001:db8::1","dev":"enp1s0","protocol":"static"}]`
)

// R-CLI-64: the static addresses and routes of the physical NICs are saved as explicit commands. A NIC with a dynamic address is left to its client,
// kernel and dhcp routes are not restored, loopback and virtual interfaces are not touched.
func TestLiveRestore_RCLI64_StaticAddressesAndRoutesOnly(t *testing.T) {
	s := liveRestore(liveAddrs, liveRoutes4, liveRoutes6)
	for _, want := range []string{
		"ip -4 addr flush dev enp1s0 scope global",
		"ip addr replace 203.0.113.2/29 dev enp1s0",
		"ip addr replace 2001:db8::2/64 dev enp1s0",
		"ip -4 addr flush dev enp2s0 scope global", // no addresses: the migrated ones go
		"ip route replace default via 203.0.113.1 dev enp1s0",
		"ip route replace 10.9.0.0/16 via 203.0.113.7 dev enp1s0",
		"ip -6 route replace default via 2001:db8::1 dev enp1s0",
		"[ -d /sys/class/net/enp1s0 ]",
		"exit $RC",
	} {
		if !strings.Contains(s, want) {
			t.Errorf("restore section lacks %q:\n%s", want, s)
		}
	}
	for _, not := range []string{"fe80::1", "enp3s0", "docker0", "127.0.0.1", "203.0.113.0/29", "10.77.0.0/16"} {
		if strings.Contains(s, not) {
			t.Errorf("restore section must not contain %q (dynamic NIC, link-local, virtual, kernel route):\n%s", not, s)
		}
	}
}

// R-CLI-64, report-44 (rig 1b, 2026-11-22: both nodes were left without a default gateway): a static IPv4 address next to a SLAAC IPv6 address. The IPv4
// address and the static default route are restored and checked; only the IPv6 family, which has the dynamic address, is left to its client.
func TestLiveRestore_RCLI64_StaticIPv4NextToSLAACIsRestored(t *testing.T) {
	addrs := `[{"ifname":"ens18","link_type":"ether","address":"aa:bb:cc:00:00:18","addr_info":[
   {"family":"inet","local":"10.77.5.181","prefixlen":24,"scope":"global"},
   {"family":"inet6","local":"2001:db8:5::181","prefixlen":64,"scope":"global","dynamic":true},
   {"family":"inet6","local":"fe80::18","prefixlen":64,"scope":"link"}]}]`
	routes := `[{"dst":"default","gateway":"10.77.5.1","dev":"ens18","protocol":"static"}]`
	routes6 := `[{"dst":"default","gateway":"fe80::1","dev":"ens18","protocol":"ra"}]`
	s := liveRestore(addrs, routes, routes6)
	for _, want := range []string{"ip link set dev ens18 up", "ip -4 addr flush dev ens18 scope global", "ip addr replace 10.77.5.181/24 dev ens18", "ip route replace default via 10.77.5.1 dev ens18"} {
		if !strings.Contains(s, want) {
			t.Errorf("restore section lacks %q:\n%s", want, s)
		}
	}
	for _, not := range []string{"ip -6 addr flush", "2001:db8:5::181", "fe80::1"} {
		if strings.Contains(s, not) {
			t.Errorf("the SLAAC family must be left to its client, %q found:\n%s", not, s)
		}
	}
	snap := takeSnapshot(addrs, routes)
	if len(snap.Addrs) != 1 || snap.Addrs[0].Prefix != "10.77.5.181/24" || snap.Default == nil || snap.Default.Gateway != "10.77.5.1" {
		t.Errorf("the rollback must verify the static IPv4 address and the default route: %+v %+v", snap.Addrs, snap.Default)
	}
}

// R-CLI-64: the section is generated from `ip` output as root, so a name or an address that is not plainly one is skipped, never quoted into a shell line.
func TestLiveRestore_RCLI64_HostileInputIsSkipped(t *testing.T) {
	addrs := `[{"ifname":"x;reboot","link_type":"ether","address":"aa:bb:cc:00:00:09","addr_info":[]},
 {"ifname":"enp1s0","link_type":"ether","address":"aa:bb:cc:00:00:01","addr_info":[{"family":"inet","local":"1.2.3.4; reboot","prefixlen":24,"scope":"global"}]}]`
	routes := `[{"dst":"default; reboot","gateway":"203.0.113.1","dev":"enp1s0","protocol":"static"}]`
	s := liveRestore(addrs, routes, "[]")
	if strings.Contains(s, "reboot") || strings.Contains(s, "x;") {
		t.Errorf("hostile text reached the script:\n%s", s)
	}
	if liveRestore("not json", "", "") == "" {
		t.Error("an unreadable snapshot still yields a valid section (it restores nothing)")
	}
}

func timerActive(e *env) {
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
}

// R-CLI-53: a rollback now starts the rollback script without waiting for the timer, cancels the timer and says so.
func TestRollbackNow_RCLI53_CancelsTheTimerAndRestores(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	log := strings.Join(e.run.Log, "\n")
	start := strings.Index(log, "sh /usr/lib/dmz/takeover-rollback.sh")
	stop := strings.Index(log, "systemctl stop dmz-takeover-rollback.timer")
	if start < 0 || stop < 0 || start > stop {
		t.Errorf("the rollback runs first, then the timer is cancelled:\n%s", log)
	}
	if out := e.out.String() + e.err.String(); !strings.Contains(out, "rolled back") || !strings.Contains(out, "timer is cancelled") {
		t.Errorf("says what happened:\n%s", out)
	}
}

func TestRollbackNow_RCLI53_NothingToRollBack(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("rollback"); rc != 0 {
		t.Fatalf("nothing to roll back is not an error: rc %d\n%s", rc, e.err)
	}
	if !strings.Contains(e.out.String(), "nothing to roll back") || !strings.Contains(e.out.String(), "dmzctl restore") {
		t.Errorf("says so and where a confirmed change is undone:\n%s", e.out)
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemctl start") {
		t.Error("nothing is started")
	}
}

func TestRollbackNow_RCLI53_FailedRollbackPrintsTheManualCommand(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	e.run.On(`^sh /usr/lib/dmz/takeover-rollback.sh`, apply.Result{Code: 1, Stderr: "boom", Err: errors.New("exit 1")})
	if rc := e.ctl("rollback"); rc == 0 {
		t.Fatal("a failed rollback fails the command")
	}
	if !strings.Contains(e.err.String(), "sh /usr/lib/dmz/takeover-rollback.sh") {
		t.Errorf("the manual command is printed:\n%s", e.err)
	}
}

// R-CLI-53: a rollback and an apply exclude each other (R-APPLY-54).
func TestRollbackNow_RCLI53_RefusesWhileTheApplyLockIsHeld(t *testing.T) {
	e := newEnv(t)
	timerActive(e)
	release, err := apply.OSFS{Root: e.root}.Lock(apply.LockPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	if rc := e.ctl("rollback"); rc == 0 || !strings.Contains(e.err.String(), "another apply is running") {
		t.Errorf("must refuse: rc %d\n%s", rc, e.err)
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemctl start") {
		t.Error("nothing is started under a held lock")
	}
}

// R-CLI-64: the takeover writes the saved addresses into the rollback script, after the network manager is back.
func TestTakeover_RCLI64_ScriptRestoresTheLiveAddresses(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^ip -j addr show`, apply.Result{Stdout: liveAddrs})
	e.run.On(`^ip -j route show$`, apply.Result{Stdout: liveRoutes4})
	e.run.On(`^ip -6 -j route show$`, apply.Result{Stdout: liveRoutes6})
	if rc := e.ctl("takeover"); rc != 0 {
		t.Fatalf("takeover: rc %d\n%s\n%s", rc, e.out, e.err)
	}
	b, err := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(b)
	nm, addr := strings.Index(s, "enable --now NetworkManager"), strings.Index(s, "ip addr replace 203.0.113.2/29 dev enp1s0")
	if nm < 0 || addr < nm {
		t.Errorf("the addresses are restored after the network manager is back:\n%s", s)
	}
}
