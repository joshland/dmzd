// SPDX-License-Identifier: GPL-2.0-only

package addrwatch

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func ddnsModel(off bool, ha bool) *model.Model {
	m := &model.Model{Wan: &model.Wan{Name: "wan0", DHCP: true}, DDNSOff: off,
		DDNS: []model.DDNS{{Provider: "route53", Name: "home.example.com"}, {Provider: "route53", Name: "vpn.example.com"}}}
	if ha {
		m.Ha = &model.Ha{}
	}
	return m
}

func wanAddr(run *apply.FakeRunner, ip string) {
	run.On(`^ip -j -4 addr show$`, apply.Result{Stdout: `[{"ifname": "wan0", "addr_info": [{"family": "inet", "scope": "global", "local": "` + ip + `"}]}]`})
}

// TestDDNSFailures_RDNS30: the failing names of the document from the state file; nothing when dynamic DNS is off or on an HA node that is not the MASTER.
func TestDDNSFailures_RDNS30(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "var/lib/dmz"), 0o755)
	os.WriteFile(filepath.Join(root, "var/lib/dmz/ddns.json"), []byte(`{"home.example.com": {"ip": "198.51.100.7", "ok": false, "result": "HTTP 403"},
		"vpn.example.com": {"ip": "198.51.100.7", "ok": true}, "gone.example.com": {"ok": false}}`), 0o644)
	fs, ok := DDNSFailures(root, ddnsModel(false, false))
	if !ok || len(fs) != 1 || fs[0].Name != "home.example.com" || fs[0].Result != "HTTP 403" {
		t.Errorf("standalone: %v %+v", ok, fs)
	}
	if _, ok := DDNSFailures(root, ddnsModel(true, false)); ok {
		t.Error("off: the rule applied")
	}
	if _, ok := DDNSFailures(root, ddnsModel(false, true)); ok {
		t.Error("HA, state unknown: the rule applied")
	}
	os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755)
	os.WriteFile(filepath.Join(root, "run/dmz/ha.state"), []byte("MASTER\n"), 0o644)
	if fs, ok := DDNSFailures(root, ddnsModel(false, true)); !ok || len(fs) != 1 {
		t.Errorf("HA MASTER: %v %+v", ok, fs)
	}
}

// TestDDNSKick_RDNS30_StartsTheUpdateOnAnAddressChange: the unit is started (without waiting) on the first address and on each change, not while the address
// stays, not on a node that does not send; a WAN VIP is the address on a pair.
func TestDDNSKick_RDNS30_StartsTheUpdateOnAnAddressChange(t *testing.T) {
	root := t.TempDir()
	run := &apply.FakeRunner{}
	var k DDNSKick
	m := ddnsModel(false, false)
	ctx := context.Background()
	wanAddr(run, "198.51.100.7")
	if !k.Check(ctx, run, root, m) {
		t.Error("the first address did not start the update")
	}
	if k.Check(ctx, run, root, m) {
		t.Error("the same address started the update")
	}
	wanAddr(run, "198.51.100.9")
	if !k.Check(ctx, run, root, m) {
		t.Error("a new address did not start the update")
	}
	if n := len(run.Ran("systemctl start --no-block dmz-ddns-update.service")); n != 2 {
		t.Errorf("started %d times", n)
	}
	if k.Check(ctx, run, root, ddnsModel(true, false)) {
		t.Error("off: started")
	}
	ha := ddnsModel(false, true)
	if k.Check(ctx, run, root, ha) {
		t.Error("HA standby: started")
	}
	os.MkdirAll(filepath.Join(root, "run/dmz"), 0o755)
	os.WriteFile(filepath.Join(root, "run/dmz/ha.state"), []byte("MASTER\n"), 0o644)
	ha.Ha.VipWan = &model.Iface{Addr: netip.MustParseAddr("203.0.113.5")}
	if !k.Check(ctx, run, root, ha) || PublicIPv4(ctx, run, ha) != "203.0.113.5" {
		t.Error("the new MASTER did not start the update with the VIP")
	}
}
