// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"errors"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// TestDiagnose_RDHCP15_ListsTheSenders: on an HA node with DHCP the doctor lists every relay that sent DHCP to the VIP as AL-DHCP-1 (a defect) with both nodes'
// own addresses, and a client as an OK line (it renews by broadcast); none is OK; an unreadable ruleset is a warning.
func TestDiagnose_RDHCP15_ListsTheSenders(t *testing.T) {
	f := newFixture(t, tunnels)
	for _, tc := range []struct {
		name    string
		senders []metrics.DHCPVIPSender
		err     error
		want    []Finding
	}{
		{"none", nil, nil, []Finding{{Level: OK, Text: "no DHCP was sent to the VIP"}}},
		{"a relay and a client", []metrics.DHCPVIPSender{{Kind: "relay", Sender: "10.99.0.1"}, {Kind: "client", Sender: "10.20.0.150"}}, nil, []Finding{
			{Level: Defect, Alert: "AL-DHCP-1", Text: "the DHCP relay 10.99.0.1 sends to the VIP"},
			{Level: OK, Text: "the DHCP client 10.20.0.150 sent to the VIP by unicast"}}},
		{"unreadable", nil, errors.New("Operation not permitted"), []Finding{{Level: Warn, Text: "the loaded firewall cannot be read"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := Diagnose(Env{Root: f.root, ConfigPath: f.cfg, PeerKeys: peerSame(),
				DHCPVIPSenders: func() ([]metrics.DHCPVIPSender, error) { return tc.senders, tc.err }})
			var got []Finding
			for _, x := range fs {
				if x.Check == "dhcp.vip" {
					got = append(got, x)
				}
			}
			if len(got) != len(tc.want) {
				t.Fatalf("%+v, want %d findings", got, len(tc.want))
			}
			for i, w := range tc.want {
				if got[i].Level != w.Level || got[i].Alert != w.Alert || !strings.Contains(got[i].Text, w.Text) {
					t.Errorf("%+v, want %+v", got[i], w)
				}
				if w.Level == Defect && !strings.Contains(got[i].Text, "10.20.0.2 (this node) and 10.20.0.3 (the peer)") {
					t.Errorf("the fix does not name both nodes: %s", got[i].Text)
				}
			}
		})
	}
}
