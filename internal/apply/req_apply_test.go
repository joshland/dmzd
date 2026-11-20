// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"
)

// R-APPLY-15. Which live virtual links an apply deletes before networkd creates the new definition (netlinks.plan_drops, tests/test_netlinks.py).
func TestLinks_RAPPLY15_PlanDrops(t *testing.T) {
	live, _, err := parseIPLink(`[
	 {"ifname":"ens18","linkinfo":{}},
	 {"ifname":"ens19","master":"br0","linkinfo":{}},
	 {"ifname":"v20","link":"ens19","linkinfo":{"info_kind":"vlan","info_data":{"id":20}}},
	 {"ifname":"br0","linkinfo":{"info_kind":"bridge"}},
	 {"ifname":"bond0","linkinfo":{"info_kind":"bond"}},
	 {"ifname":"mine","link":"ens18","linkinfo":{"info_kind":"vlan","info_data":{"id":7}}},
	 {"ifname":"he-ens18","linkinfo":{"info_kind":"sit","info_data":{"local":"10.77.5.160","remote":"10.77.5.165","ttl":255}}},
	 {"ifname":"he-any","linkinfo":{"info_kind":"sit","info_data":{"remote":"198.51.100.238","ttl":255}}},
	 {"ifname":"sit0","linkinfo":{"info_kind":"sit","info_data":{"proto":"ip6ip"}}}]`)
	if err != nil {
		t.Fatal(err)
	}
	v20 := VLink{Name: "v20", Kind: "vlan", Parent: "ens19", ID: 20}
	he := VLink{Name: "he-ens18", Kind: "sit", Local: "10.77.5.160", Remote: "10.77.5.165", TTL: 255}
	tests := []struct {
		name    string
		old     []string
		planned []VLink
		mgmt    []string
		force   bool
		drops   string // name: why, joined by |
		blocked string
	}{
		{"unchanged is kept", []string{"v20"}, []VLink{v20}, nil, false, "", ""},
		{"parent changed", []string{"v20"}, []VLink{{Name: "v20", Kind: "vlan", Parent: "br0", ID: 20}}, nil, false, "v20: VLAN 20 on ens19, the plan wants VLAN 20 on br0", ""},
		{"id changed", []string{"v20"}, []VLink{{Name: "v20", Kind: "vlan", Parent: "ens19", ID: 21}}, nil, false, "v20: VLAN 20 on ens19, the plan wants VLAN 21 on ens19", ""},
		{"left the config", []string{"v20"}, nil, nil, false, "v20: no longer in links:", ""},
		{"kind changed", []string{"br0"}, []VLink{{Name: "br0", Kind: "bond"}}, nil, false, "br0: is a bridge, the plan wants a bond", ""},
		{"bridge options are not compared", []string{"br0"}, []VLink{{Name: "br0", Kind: "bridge"}}, nil, false, "", ""},
		{"a link the formula never made is left alone", nil, nil, nil, false, "", ""},
		{"a planned name that exists with another definition is claimed", nil, []VLink{{Name: "mine", Kind: "vlan", Parent: "ens19", ID: 7}}, nil, false,
			"mine: VLAN 7 on ens18, the plan wants VLAN 7 on ens19", ""},
		{"not live or not a candidate kind is skipped", []string{"gone", "ens18"}, []VLink{{Name: "v99", Kind: "vlan", Parent: "ens19", ID: 99}}, nil, false, "", ""},
		{"same tunnel is kept", []string{"he-ens18"}, []VLink{he}, nil, false, "", ""},
		{"tunnel remote changed", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Local: "10.77.5.160", Remote: "198.51.100.238", TTL: 255}}, nil, false,
			"he-ens18: tunnel 10.77.5.160 -> 10.77.5.165 ttl 255, the plan wants 10.77.5.160 -> 198.51.100.238 ttl 255", ""},
		{"tunnel local changed", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Local: "10.77.5.170", Remote: "10.77.5.165", TTL: 255}}, nil, false,
			"he-ens18: tunnel 10.77.5.160 -> 10.77.5.165 ttl 255, the plan wants 10.77.5.170 -> 10.77.5.165 ttl 255", ""},
		{"tunnel ttl changed", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Local: "10.77.5.160", Remote: "10.77.5.165", TTL: 64}}, nil, false,
			"he-ens18: tunnel 10.77.5.160 -> 10.77.5.165 ttl 255, the plan wants 10.77.5.160 -> 10.77.5.165 ttl 64", ""},
		{"an unset local is any", []string{"he-any"}, []VLink{{Name: "he-any", Kind: "sit", Remote: "198.51.100.238", TTL: 255}}, nil, false, "", ""},
		{"report-18: an unset local accepts the address the WAN lease gave the live tunnel", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Remote: "10.77.5.165", TTL: 255}}, nil, false, "", ""},
		{"report-30b: the plan Local \"any\" (what options.go writes for an unset local) is not drift against the lease address", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Local: "any", Remote: "10.77.5.165", TTL: 255}}, nil, false, "", ""},
		{"report-18: an unset local still drops on a changed remote", []string{"he-ens18"}, []VLink{{Name: "he-ens18", Kind: "sit", Remote: "198.51.100.238", TTL: 255}}, nil, false,
			"he-ens18: tunnel 10.77.5.160 -> 10.77.5.165 ttl 255, the plan wants any -> 198.51.100.238 ttl 255", ""},
		{"a tunnel that left the config, never sit0", []string{"he-ens18"}, nil, nil, false, "he-ens18: no longer in links:", ""},
		{"VLANs before the bridge they sit on", []string{"br0", "v20"}, nil, nil, false, "v20: no longer in links:|br0: no longer in links:", ""},
		{"the management link is blocked", []string{"v20"}, nil, []string{"v20"}, false, "v20: no longer in links:", "v20"},
		{"force accepts the cut", []string{"v20"}, nil, []string{"v20"}, true, "v20: no longer in links:", ""},
		{"a member of a dropped bridge is the management link", []string{"br0"}, nil, []string{"ens19"}, false, "br0: no longer in links:", "br0"},
		{"another link does not block", []string{"v20"}, nil, []string{"ens18"}, false, "v20: no longer in links:", ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			drops, blocked := planDrops(live, tc.old, tc.planned, tc.mgmt, tc.force)
			var got []string
			for _, d := range drops {
				got = append(got, d.Name+": "+d.Why)
			}
			if g := strings.Join(got, "|"); g != tc.drops {
				t.Errorf("drops = %q, want %q", g, tc.drops)
			}
			if b := strings.Join(blocked, ","); b != tc.blocked {
				t.Errorf("blocked = %q, want %q", b, tc.blocked)
			}
		})
	}
}

// R-APPLY-15. The old names come from the Name= of the formula's link and tunnel .netdev files in sorted path order; others and unreadable files are ignored.
func TestLinks_RAPPLY15_OldNames(t *testing.T) {
	e, fsys, _ := newEnv(t, nil, Extras{}, nil)
	fsys.Put("/etc/systemd/network/05-dmz-link-v20.netdev", "[NetDev]\nName=v20\nKind=vlan\n", 0o644)
	fsys.Put("/etc/systemd/network/05-dmz-link-br0.netdev", "[NetDev]\nName=br0\nKind=bridge\n", 0o644)
	fsys.Put("/etc/systemd/network/05-dmz-tunnel-he-ens18.netdev", "[NetDev]\nName=he-ens18\nKind=sit\n", 0o644)
	fsys.Put("/etc/systemd/network/10-user.netdev", "[NetDev]\nName=theirs\nKind=vlan\n", 0o644)
	names, byName := e.netdevFiles()
	if got := strings.Join(names, ","); got != "br0,v20,he-ens18" && got != "br0,he-ens18,v20" {
		t.Errorf("names = %q", got)
	}
	if byName["br0"] != "/etc/systemd/network/05-dmz-link-br0.netdev" || byName["theirs"] != "" {
		t.Errorf("byName = %v", byName)
	}
	if _, _, err := parseIPLink(""); err != nil {
		t.Errorf("empty ip output: %v", err)
	}
}

// R-APPLY-15. A failing `ip link show` fails the apply with its stderr; a failed `ip link del` fails only when the device is still there; check mode deletes nothing.
func TestLinks_RAPPLY15_RunErrors(t *testing.T) {
	x := Extras{VirtualLinks: []VLink{{Name: "v10", Kind: "vlan", Parent: "br1", ID: 10}}}
	live := `[{"ifname":"v10","link":"eth1","linkinfo":{"info_kind":"vlan","info_data":{"id":10}}}]`
	tests := []struct {
		name    string
		check   bool
		setup   func(run *FakeRunner)
		wantErr string
		wantDel int
	}{
		{"ip link show fails", false, func(r *FakeRunner) { r.On(`^ip -d -j link show`, Result{Code: 1, Stderr: "boom\n"}) }, "ip link show failed: boom", 0},
		{"delete fails and the link is still there", false, func(r *FakeRunner) {
			r.On(`^ip -d -j link show`, Result{Stdout: live})
			r.On(`^ip link del`, Result{Code: 1, Stderr: "busy"})
			r.On(`^ip link show v10`, Result{})
		}, "cannot delete v10: busy", 1},
		{"delete fails but the link is gone", false, func(r *FakeRunner) {
			r.On(`^ip -d -j link show`, Result{Stdout: live})
			r.On(`^ip link del`, Result{Code: 1, Stderr: "no such device"})
			r.On(`^ip link show v10`, Result{Code: 1})
		}, "", 1},
		{"check mode deletes nothing", true, func(r *FakeRunner) { r.On(`^ip -d -j link show`, Result{Stdout: live}) }, "", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, _, run := newEnv(t, nil, x, func(o *Options) { o.Check = tc.check })
			run.Rules = nil // the rule added last wins: the general answers first
			run.On(`^ip link show`, Result{})
			tc.setup(run)
			err := e.virtualLinks(context.Background())
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Errorf("err = %v, want %q", err, tc.wantErr)
			}
			if n := len(run.Ran("ip link del")); n != tc.wantDel {
				t.Errorf("ip link del ran %d times, want %d", n, tc.wantDel)
			}
		})
	}
}
