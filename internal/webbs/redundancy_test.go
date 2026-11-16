// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// rendered is the content of every file the core renders for a draft: the bond, VLAN and link files are checked here, on
// the rendered text, since no hardware is at hand to run them.
func rendered(t *testing.T, b []byte) string {
	t.Helper()
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatalf("the core does not resolve the draft: %v", err)
	}
	var all strings.Builder
	for _, f := range render.Render(m).Files {
		all.WriteString("== " + f.Path + "\n" + f.Content)
	}
	return all.String()
}

// TestDraft_WANBond_RWEB15: a WAN on an active-backup bond of two NICs drafts, validates, and renders a bond with its primary member.
func TestDraft_WANBond_RWEB15(t *testing.T) {
	f := standalone()
	f.WANMAC2 = "aa:bb:cc:dd:ee:05"
	b, msgs, err := Draft(f)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("%v %v\n%s", err, msgs, b)
	}
	out := rendered(t, b)
	for _, want := range []string{"Kind=bond", "Mode=active-backup", "PrimarySlave=yes"} {
		if !strings.Contains(out, want) {
			t.Errorf("the WAN bond renders without %q:\n%s", want, out)
		}
	}
}

// TestDraft_LANBondAndVLANs_RWEB15: a LAN on a bond with two VLANs (the primary LAN and an extra zone) drafts and renders the VLAN
// devices on the bond.
func TestDraft_LANBondAndVLANs_RWEB15(t *testing.T) {
	f := standalone()
	f.LANMAC2 = "aa:bb:cc:dd:ee:06"
	f.LANVLAN = 20
	f.Zones = []Zone{{Name: "guest", VLAN: 30, Address: "10.30.0.1/24", DHCP: true, DHCPFrom: "10.30.0.100", DHCPTo: "10.30.0.199", DNS: true}}
	b, msgs, err := Draft(f)
	if err != nil || len(msgs) != 0 {
		t.Fatalf("%v %v\n%s", err, msgs, b)
	}
	out := rendered(t, b)
	for _, want := range []string{"Name=lanbond", "Kind=vlan", "Id=20", "Id=30"} {
		if !strings.Contains(out, want) {
			t.Errorf("the LAN renders without %q:\n%s", want, out)
		}
	}
	if strings.Contains(string(b), "lantrunk") {
		t.Errorf("a bonded LAN declares a separate trunk:\n%s", b)
	}
}

// TestDraft_VLANsOnTheLANNIC_RWEB15: VLANs on a LAN NIC with no bond go through one trunk link, and a VLAN zone needs the LAN's VLAN.
func TestDraft_VLANsOnTheLANNIC_RWEB15(t *testing.T) {
	check(t, func() Form {
		f := standalone()
		f.LANVLAN = 20
		f.Zones = []Zone{{Name: "guest", VLAN: 30, Address: "10.30.0.1/24", DHCP: true, DHCPFrom: "10.30.0.100", DHCPTo: "10.30.0.199", DNS: true}}
		return f
	}, []tcase{
		{"valid", func(f *Form) {}, ""},
		{"VLAN zone with an untagged LAN", func(f *Form) { f.LANVLAN = 0 }, "needs the LAN to carry VLANs"},
		{"VLAN used twice", func(f *Form) { f.Zones[0].VLAN = 20 }, "VLAN 20 is used already"},
		{"zone with a NIC and a VLAN", func(f *Form) { f.Zones[0].MAC = "aa:bb:cc:dd:ee:04" }, "not both"},
		{"VLAN out of range", func(f *Form) { f.Zones[0].VLAN = 5000 }, "1 to 4094"},
		{"LAN VLAN out of range", func(f *Form) { f.LANVLAN = -1 }, "untagged"},
		{"bond second NIC is the WAN", func(f *Form) { f.LANMAC2 = f.WANMAC }, "same NIC"},
	})
	b, msgs, err := Draft(func() Form {
		f := standalone()
		f.LANVLAN = 20
		f.Zones = []Zone{{Name: "guest", VLAN: 30, Address: "10.30.0.1/24", DHCP: true, DHCPFrom: "10.30.0.100", DHCPTo: "10.30.0.199", DNS: true}}
		return f
	}())
	if err != nil || len(msgs) != 0 {
		t.Fatalf("%v %v", err, msgs)
	}
	if !strings.Contains(string(b), "name: lantrunk") {
		t.Errorf("the VLANs do not hang off one trunk:\n%s", b)
	}
}

// TestFlow_BondAndVLAN_RWEB15: the bond and VLAN fields survive the form: they are posted, checked and saved, and the saved file
// validates with the links in it.
func TestFlow_BondAndVLAN_RWEB15(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	v := formValues(standalone())
	v.Set("wan_mac2", "aa:bb:cc:dd:ee:05")
	v.Set("lan_vlan", "20")
	v.Set("zone1_name", "guest")
	v.Set("zone1_vlan", "30")
	v.Set("zone1_address", "10.30.0.1/24")
	v.Set("zone1_dhcp", "on")
	v.Set("zone1_dhcp_from", "10.30.0.100")
	v.Set("zone1_dhcp_to", "10.30.0.199")
	v.Set("zone1_dns", "on")
	rec := f.do(http.MethodPost, "/save", v, nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("save: %d", rec.Code)
	}
	b, err := os.ReadFile(filepath.Join(f.out, "gateway.yml"))
	if err != nil {
		t.Fatalf("no file: %v\n%s", err, rec.Body.String())
	}
	s := string(b)
	for _, want := range []string{"kind: bond", "kind: vlan", "name: v20", "name: v30"} {
		if !strings.Contains(s, want) {
			t.Errorf("saved file lacks %q:\n%s", want, s)
		}
	}
}
