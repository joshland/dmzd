// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-52 with report-180: the rollback deletes the devices dmzd's .netdev files made that were not there before the takeover, before the files go and
// networkd reloads (the previous manager's own VLAN 421 could not come back while dmzd's wan0 held that id). A link that existed before is kept.
func TestRollback_RCLI52_Report180_DropsTheLinksTheTakeoverMade(t *testing.T) {
	addr := `[{"ifname":"lo"},{"ifname":"eth0"},{"ifname":"eth0.421"},{"ifname":"br0"}]`
	if got := strings.Join(linkNames(addr), " "); got != "lo eth0 eth0.421 br0" {
		t.Fatalf("linkNames = %q", got)
	}
	if got := linkNames("not json"); got == nil || len(got) != 0 {
		t.Fatalf("linkNames of a bad text = %#v, want empty and not nil", got)
	}
	script := assembleRollbackScriptWith(nil, "1", "", "RC=0\nexit $RC\n", linkNames(addr))
	drop, rm := strings.Index(script, "BEFORE_LINKS="), strings.Index(script, "rm -f /etc/systemd/network/*-dmz-*.network")
	if drop < 0 || rm < 0 || drop > rm {
		t.Fatalf("the device loop must come before the files go:\n%s", script)
	}
	if assembleRollbackScriptFor(nil, "1", "", "RC=0\nexit $RC\n") != assembleRollbackScriptWith(nil, "1", "", "RC=0\nexit $RC\n", nil) ||
		strings.Contains(assembleRollbackScriptFor(nil, "1", "", "x\n"), "BEFORE_LINKS") {
		t.Error("without the list of links the script is as it was")
	}
	// the loop itself, on a fake /etc/systemd/network and a fake ip: wan0 and lan0 are new (deleted), br0 existed (kept), mgmt0 is not live (skipped)
	dir := t.TempDir()
	netd := filepath.Join(dir, "network")
	sys := filepath.Join(dir, "sys")
	for _, n := range []string{"wan0", "lan0", "br0"} {
		if err := os.MkdirAll(filepath.Join(sys, n), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	_ = os.MkdirAll(netd, 0o755)
	for _, n := range []string{"wan0", "lan0", "br0", "mgmt0"} {
		_ = os.WriteFile(filepath.Join(netd, "05-dmz-link-"+n+".netdev"), []byte("# dmzd\n[NetDev]\nName="+n+"\nKind=vlan\n"), 0o644)
	}
	bin := filepath.Join(dir, "bin")
	_ = os.MkdirAll(bin, 0o755)
	_ = os.WriteFile(filepath.Join(bin, "ip"), []byte("#!/bin/sh\necho \"$@\" >> "+filepath.Join(dir, "ip.log")+"\n"), 0o755)
	loop := strings.NewReplacer("/etc/systemd/network", netd, "/sys/class/net", sys).Replace(dropNewLinksFor(linkNames(addr)))
	cmd := exec.Command("/bin/sh", "-c", loop)
	cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	got, _ := os.ReadFile(filepath.Join(dir, "ip.log"))
	if string(got) != "link del lan0\nlink del wan0\n" {
		t.Errorf("ip ran:\n%s", got)
	}
}

// R-CLI-52, Q-CLI-18 with report-180 (bed V34, before this fix): the rename back finds a NIC by its MAC, and a VLAN device carries its parent's MAC.
// A VLAN gets no rename-back loop of its own, and every loop looks only at devices with hardware behind them, so the loops never rename the trunk
// to a VLAN's name (the box came back with its NIC called eth0.427 and only that one network).
func TestRollback_RCLI52_Report180_VLANsAreNotRenamedBack(t *testing.T) {
	addr := `[{"ifname":"eth0","link_type":"ether","address":"52:54:00:aa:00:02"},` +
		`{"ifname":"eth0.450","link":"eth0","link_type":"ether","address":"52:54:00:aa:00:02"},` +
		`{"ifname":"eth0.421","link":"eth0","link_type":"ether","address":"52:54:00:aa:00:02"}]`
	s := renameBack(addr)
	if strings.Count(s, "for d in /sys/class/net/*") != 1 || !strings.Contains(s, "name eth0;") || strings.Contains(s, "eth0.4") {
		t.Fatalf("one loop, for the NIC only:\n%s", s)
	}
	if !strings.Contains(s, `[ -e "$d/device" ] || continue`) {
		t.Fatalf("the loop must skip devices without hardware (a VLAN of the same MAC):\n%s", s)
	}
	// the loop in a shell, on a fake /sys: the NIC is wan0 now (renamed by the takeover) and a VLAN with its MAC sorts first
	root := t.TempDir()
	for _, d := range []struct {
		name, mac string
		dev       bool
	}{{"aaa.450", "52:54:00:aa:00:02", false}, {"wan0", "52:54:00:aa:00:02", true}} {
		p := filepath.Join(root, d.name)
		_ = os.MkdirAll(p, 0o755)
		_ = os.WriteFile(filepath.Join(p, "address"), []byte(d.mac+"\n"), 0o644)
		if d.dev {
			_ = os.MkdirAll(filepath.Join(p, "device"), 0o755)
		}
	}
	sh := strings.ReplaceAll(s, "/sys/class/net", root)
	sh = strings.ReplaceAll(sh, "ip link set dev \"$cur\" name eth0;", "echo RENAME \"$cur\";")
	sh = strings.ReplaceAll(sh, "ip link set", "true")
	out, err := exec.Command("sh", "-c", sh).CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "RENAME wan0" {
		t.Fatalf("got %q (%v), want the NIC renamed and the VLAN left:\n%s", out, err, sh)
	}
}
