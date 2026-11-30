// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func ctOut(internal, external int) string {
	return fmt.Sprintf("cache internal:\ncurrent active connections:\t %d\nconnections created: 9\tfailed: 0\n\ncache external:\ncurrent active connections:\t %d\nconnections created: 50\tfailed: 0\n",
		internal, external)
}

// TestStatus_RHA36_StandbyHoldsTooFewFlows: `ha status` compares the standby's external cache with the active node's internal cache, read from the peer's
// pair facts, from either node. A standby that holds under half of 100 or more flows makes the failover NOT ready, with the reason and the fix (report-81:
// 146 of about 700 while every status said ready); a healthy pair is ready and shows the comparison; a peer that cannot be read is said, not a reason; a
// node with no link to its peer's API compares nothing.
func TestStatus_RHA36_StandbyHoldsTooFewFlows(t *testing.T) {
	orig := PeerConntrack
	t.Cleanup(func() { PeerConntrack = orig })
	peer := func(c *api.ConntrackCounts, linked bool, err error) {
		PeerConntrack = func(*cli.Ctx, *model.Model) (*api.ConntrackCounts, bool, error) { return c, linked, err }
	}
	tests := []struct {
		name      string
		state, ip string
		local     string
		peerC     *api.ConntrackCounts
		linked    bool
		err       error
		want      []string
		notWant   []string
	}{
		{"standby short", "BACKUP", ipJBackup, ctOut(3, 146), &api.ConntrackCounts{Internal: 700, External: 2}, true, nil,
			[]string{"failover     NOT ready\n", "the standby holds 146 of the active node's 700 flows (under 50%): idle flows would be lost at a failover", "sudo dmzctl ha resync",
				"  pair       the standby holds 146 of the active node's 700 flows\n"}, nil},
		{"active sees a short standby", "MASTER", ipJ, ctOut(700, 0), &api.ConntrackCounts{Internal: 2, External: 146}, true, nil,
			[]string{"failover     NOT ready\n", "the standby holds 146 of the active node's 700 flows"}, nil},
		{"healthy", "MASTER", ipJ, ctOut(700, 0), &api.ConntrackCounts{Internal: 2, External: 690}, true, nil,
			[]string{"failover     ready\n", "  pair       the standby holds 690 of the active node's 700 flows\n"}, []string{"NOT ready"}},
		{"small table", "BACKUP", ipJBackup, ctOut(1, 3), &api.ConntrackCounts{Internal: 40}, true, nil,
			[]string{"failover     ready\n", "the standby holds 3 of the active node's 40 flows"}, []string{"NOT ready"}},
		{"peer unreadable", "BACKUP", ipJBackup, ctOut(1, 3), nil, true, errors.New("connection refused"),
			[]string{"failover     ready\n", "  pair       cannot compare with the peer: connection refused\n"}, nil},
		{"no peer link", "BACKUP", ipJBackup, ctOut(1, 3), nil, false, nil,
			[]string{"failover     ready\n"}, []string{"  pair "}},
		{"fault compares nothing", "FAULT", ipJBackup, ctOut(1, 3), &api.ConntrackCounts{Internal: 700}, true, nil,
			nil, []string{"  pair ", "flows (under"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, "gateway-ha-vpn.yml")
			e.haRunner(tc.ip)
			e.run.On(`^conntrackd -C /etc/conntrackd/conntrackd.conf -s$`, apply.Result{Stdout: tc.local})
			e.write("run/dmz/ha.state", tc.state+"\n")
			peer(tc.peerC, tc.linked, tc.err)
			if rc := e.ctl("status"); rc != 0 {
				t.Fatalf("rc %d %s", rc, e.err)
			}
			for _, s := range tc.want {
				if !strings.Contains(e.out.String(), s) {
					t.Errorf("missing %q in\n%s", s, e.out)
				}
			}
			for _, s := range tc.notWant {
				if strings.Contains(e.out.String(), s) {
					t.Errorf("unexpected %q in\n%s", s, e.out)
				}
			}
		})
	}
}
