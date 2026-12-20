// SPDX-License-Identifier: GPL-2.0-only

package nicbind

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestResolve_QWEB13_NamesBecomeMACs: every slot kind (the WAN, a zone of a list, the HA interface, an ethernet link, a bond member) binds its device
// name to the NIC's MAC; a slot already bound by MAC is kept; a missing NIC, one NIC named twice, and a name on a NIC a MAC binding holds refuse and
// change nothing.
func TestResolve_QWEB13_NamesBecomeMACs(t *testing.T) {
	nics := []NIC{{"ens18", "52:54:00:00:00:18"}, {"ens19", "52:54:00:00:00:19"}, {"ens20", "52:54:00:00:00:20"}, {"ens21", "52:54:00:00:00:21"},
		{"ens22", "52:54:00:00:00:22"}}
	for _, tc := range []struct {
		name, doc, want string // want: the canonical result, or the refusal
		lines           int
	}{
		{"every slot kind", `wan: {name: wan0, match: {name: ens18}}
lan:
  - {name: lan0, match: {name: ens19}}
  - {name: dmz0, match: {mac: "52:54:00:00:00:22"}}
ha: {interface: {name: ha0, match: {name: ens20}}}
links:
  - {name: up0, kind: ethernet, match: {name: ens21}}
`, "", 4},
		{"bond member", "links:\n  - {name: bond0, kind: bond, members: [{match: {name: ens18}}, {match: {name: ens19}}]}\n", "", 2},
		{"missing", "wan: {name: wan0, match: {name: eth9}}\n", `wan0: there is no NIC "eth9" on this box`, 0},
		{"twice", "wan: {name: wan0, match: {name: ens18}}\nlan: {name: lan0, match: {name: ens18}}\n", "lan0: the NIC ens18 is already bound to wan0", 0},
		{"held by a MAC binding", "wan: {name: wan0, match: {mac: \"52:54:00:00:00:18\"}}\nlan: {name: lan0, match: {name: ens18}}\n", "already bound to wan0", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v, err := config.Parse([]byte(tc.doc))
			if err != nil {
				t.Fatal(err)
			}
			doc := v.(*config.Map)
			before := config.Canonical(doc)
			lines, err := Resolve(doc, nics)
			if tc.want != "" {
				if err == nil || !strings.Contains(err.Error(), tc.want) {
					t.Errorf("err %v, want %q", err, tc.want)
				}
				if config.Canonical(doc) != before {
					t.Error("a refused resolve changed the document")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(lines) != tc.lines {
				t.Errorf("%d lines, want %d: %v", len(lines), tc.lines, lines)
			}
			out, _ := cli.Dump(doc)
			if strings.Contains(out, "name: ens") {
				t.Errorf("a device name is left:\n%s", out)
			}
			for _, s := range Slots(doc) {
				if Placeholder(s) != "" {
					t.Errorf("%s still a placeholder", s.Name)
				}
			}
		})
	}
}

// TestSlots_RCLI104_UplinksAndInterfaces: an uplink and a plain interface bind a NIC by match as the WAN does, so the portable export of R-CLI-104
// drops their MACs and the import binds them (found with Q-CLI-27).
func TestSlots_RCLI104_UplinksAndInterfaces(t *testing.T) {
	v, err := config.Parse([]byte(`wan: {name: wan0, match: {mac: "aa:bb:cc:dd:ee:01"}}
uplinks:
  - {name: wan1, match: {mac: "aa:bb:cc:dd:ee:03"}, address: dhcp}
interfaces:
  - {name: ens21, match: {mac: "aa:bb:cc:dd:ee:05"}, addresses: [10.20.0.1/24]}
`))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, s := range Slots(v.(*config.Map)) {
		names = append(names, s.Name)
	}
	if got := strings.Join(names, " "); got != "wan0 wan1 ens21" {
		t.Errorf("slots %q, want wan0 wan1 ens21", got)
	}
}
