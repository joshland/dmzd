// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"context"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

// The trunk of report-180 before the takeover: Arch's own networkd made eth0.421, eth0.427 and eth0.450 on the NIC that the configuration declares
// as the ethernet link ix0 (matched by its name eth0, or by its MAC). The plan wants wan0, lan0 and mgmt0 with the same ids on ix0.
const trunkLive = `[
 {"ifname":"eth0","address":"52:54:00:aa:00:01","linkinfo":{}},
 {"ifname":"eth0.421","link":"eth0","address":"52:54:00:aa:00:01","linkinfo":{"info_kind":"vlan","info_data":{"id":421}}},
 {"ifname":"eth0.427","link":"eth0","address":"52:54:00:aa:00:01","linkinfo":{"info_kind":"vlan","info_data":{"id":427}}},
 {"ifname":"eth0.450","link":"eth0","address":"52:54:00:aa:00:01","linkinfo":{"info_kind":"vlan","info_data":{"id":450}}},
 {"ifname":"eth0.99","link":"eth0","address":"52:54:00:aa:00:01","linkinfo":{"info_kind":"vlan","info_data":{"id":99}}},
 {"ifname":"eth1.421","link":"eth1","address":"52:54:00:bb:00:01","linkinfo":{"info_kind":"vlan","info_data":{"id":421}}}
]`

var trunkPlanned = []VLink{{Name: "wan0", Kind: "vlan", Parent: "ix0", ID: 421}, {Name: "lan0", Kind: "vlan", Parent: "ix0", ID: 427},
	{Name: "mgmt0", Kind: "vlan", Parent: "ix0", ID: 450}}

// R-APPLY-66: a VLAN that is not dmzd's and sits on a planned VLAN's parent (by the link's name, its match name or its MAC) with the same id is dropped;
// another id on that parent, the same id on another NIC, and dmzd's own candidates are not.
func TestForeignVLANs_RAPPLY66_Report180(t *testing.T) {
	live, raw, err := parseIPLink(trunkLive)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name  string
		links []Link
		cand  map[string]bool
		want  []string
	}{
		{"matched by name", []Link{{Name: "ix0", MatchName: "eth0"}}, nil, []string{"eth0.421", "eth0.427", "eth0.450"}},
		{"matched by MAC", []Link{{Name: "ix0", Mac: "52:54:00:AA:00:01"}}, nil, []string{"eth0.421", "eth0.427", "eth0.450"}},
		{"the link keeps the kernel name", nil, nil, nil}, // parent ix0 is no live device and no link names eth0: nothing matches
		{"dmzd's own are R-APPLY-15's", []Link{{Name: "ix0", MatchName: "eth0"}}, map[string]bool{"eth0.427": true}, []string{"eth0.421", "eth0.450"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			drops, takes := foreignVLANs(live, raw, tc.cand, trunkPlanned, tc.links)
			var got []string
			for _, d := range drops {
				got = append(got, d.Name)
			}
			if strings.Join(got, ",") != strings.Join(tc.want, ",") {
				t.Fatalf("drops = %v, want %v", got, tc.want)
			}
			if len(tc.want) > 0 && (takes["eth0.421"] != "wan0" || !strings.Contains(drops[0].Why, "VLAN 421 on eth0 is not dmzd's; wan0 takes that VLAN")) {
				t.Errorf("takes %v, why %q", takes, drops[0].Why)
			}
		})
	}
	// a trunk link named as the NIC (no rename) matches by its own name
	drops, _ := foreignVLANs(live, raw, nil, []VLink{{Name: "wan0", Kind: "vlan", Parent: "eth0", ID: 421}}, nil)
	if len(drops) != 1 || drops[0].Name != "eth0.421" {
		t.Errorf("parent by its own name: %v", drops)
	}
}

// R-APPLY-66 with R-APPLY-16: the session's VLAN is dropped when the planned VLAN that takes its id carries the session's own address (the session
// moves); otherwise the drop is blocked, unless --force-network.
func TestForeignVLANs_RAPPLY66_TheSessionMovesOrIsBlocked(t *testing.T) {
	netw := func(name, addr string) *plan.File {
		return &plan.File{Path: "/etc/systemd/network/10-dmz-link-" + name + ".network", Content: "[Match]\nName=" + name + "\n\n[Network]\nAddress=" + addr + "\n"}
	}
	for _, tc := range []struct {
		name      string
		mgmtAddr  string
		force     bool
		wantErr   string
		wantDel   int
		wantMoved bool
	}{
		{"the session's address moves to mgmt0", "172.16.77.199/24", false, "", 3, true},
		{"mgmt0 has another address", "172.16.77.200/24", false, "would delete eth0.450, the link your management session", 0, false},
		{"forced", "172.16.77.200/24", true, "", 3, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := &plan.Plan{Files: []*plan.File{netw("wan0", "203.0.113.10/24"), netw("mgmt0", tc.mgmtAddr)}}
			x := Extras{VirtualLinks: trunkPlanned, Links: []Link{{Name: "ix0", MatchName: "eth0"}}}
			e, _, run := newEnv(t, p, x, func(o *Options) { o.SSHConnection = "172.16.77.1 50000 172.16.77.199 22"; o.ForceNetwork = tc.force })
			run.Rules = nil
			run.On(`^ip link show`, Result{Code: 1})
			run.On(`^ip link del`, Result{})
			run.On(`^ip -d -j link show`, Result{Stdout: trunkLive})
			run.On(`^ip -j route get 172.16.77.1`, Result{Stdout: `[{"dst":"172.16.77.1","dev":"eth0.450","prefsrc":"172.16.77.199"}]`})
			err := e.virtualLinks(context.Background())
			if tc.wantErr == "" && err != nil || tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
			if n := len(run.Ran("ip link del")); n != tc.wantDel {
				t.Errorf("ip link del ran %d times, want %d", n, tc.wantDel)
			}
			moved := false
			for _, d := range e.report.Drops {
				if d.Name == "eth0.450" && strings.Contains(d.Why, "with the address of your session (172.16.77.199)") {
					moved = true
				}
			}
			if moved != tc.wantMoved {
				t.Errorf("the drop says the session moves: %v, want %v (%v)", moved, tc.wantMoved, e.report.Drops)
			}
		})
	}
}

func TestPlannedAddrs_RAPPLY66(t *testing.T) {
	files := []string{"[Match]\nName=mgmt0\n\n[Network]\nAddress=172.16.77.199/24\nAddress=2001:db8::1/64\n", "[Match]\nName=wan0\n\n[Network]\nAddress=203.0.113.10/24\n"}
	got := plannedAddrs(files, "mgmt0")
	if len(got) != 2 || !got["172.16.77.199"] || !got["2001:db8::1"] || plannedAddrs(files, "lan0")["203.0.113.10"] {
		t.Errorf("plannedAddrs = %v", got)
	}
}
