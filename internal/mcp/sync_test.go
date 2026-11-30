// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"encoding/json"
	"strings"
	"testing"
)

// R-AI-10: dmz_sync_status reads the HA sync state with the plan token (GET /v1/status and GET /v1/sync/status, both read scope), never calls anything
// that changes the box, reports the role, the switch, the last results, the peer and the drift, and reads it in words: the fix of a drift is a push
// from the primary, never an edit of the standby.
func TestSyncStatus_RAI10(t *testing.T) {
	haMaster := `{"version":"2.0.37","pending":null,"ha":{"role":"primary","state":"MASTER","sync":{"off":false},"last":{"push":{"kind":"push","at":"2026-11-30T10:00:00Z","ok":true}}}}`
	haBackupOff := `{"version":"2.0.37","pending":null,"ha":{"role":"secondary","state":"BACKUP","sync":{"off":true,"reason":"A/B test","by":"joshua","since":"2026-11-30T09:00:00Z"},` +
		`"last":{"keys":{"kind":"keys","at":"2026-11-30T10:00:00Z","ok":false,"cause":"unreachable","error":"This node could not pull the tunnel keys from the primary: the peer cannot be reached"}}}}`
	digA, digB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	drift := `{"local":"x","peer":"y","in_sync":false,"zone_diff":[{"zone":"lan0","key":"dhcp","a":"1","b":"2"}],"sections":{"firewall":{"local":"` + digA + `","peer":"` + digB + `","equal":false},` +
		`"vpn":{"local":"` + digA + `","peer":"` + digA + `","equal":true}},"pair_protocol":2,"peer_pair_protocol":2,"dmzd_version":"2.0.37","peer_dmzd_version":"2.0.37"}`
	same := `{"local":"x","peer":"x","in_sync":true,"sections":{"firewall":{"local":"` + digA + `","peer":"` + digA + `","equal":true}},"pair_protocol":2,"peer_pair_protocol":2,"dmzd_version":"2.0.37","peer_dmzd_version":"2.0.36"}`
	for _, tc := range []struct {
		name                string
		status, sync, serr  string
		want                map[string]any // top-level fields of the answer
		has, hasNot         []string
		differ              []string
		reachable, nopeer   bool
		noSyncCall, noDrift bool
	}{
		{name: "no HA", status: `{"version":"2.0.37","pending":null}`, want: map[string]any{"ha": false}, has: []string{"HA is not configured"}, noSyncCall: true, noDrift: true},
		{name: "drift on the master", status: haMaster, sync: drift, want: map[string]any{"ha": true, "role": "primary", "vrrp_state": "MASTER"}, reachable: true, differ: []string{"firewall"},
			has: []string{"DRIFT: the nodes differ in firewall", "correct the configuration on the primary", "dmzctl ha sync push", "Never edit the standby", `"zone": "lan0"`, `"setting": "dhcp"`, digA}},
		{name: "in sync, builds differ", status: haMaster, sync: same, want: map[string]any{"ha": true}, reachable: true, differ: []string{},
			has: []string{"is the same", `"builds_differ": true`}, hasNot: []string{"DRIFT"}},
		{name: "the standby, sync off, peer unreachable", status: haBackupOff, serr: "the peer is unreachable: dial tcp: connection refused", want: map[string]any{"vrrp_state": "BACKUP"}, noDrift: true,
			has: []string{"standby (BACKUP): do not edit it", "Sync is switched OFF on this node on purpose (A/B test, by joshua)", "The last keys failed (unreachable)", "does not answer", `"reachable": false`}},
		{name: "not linked", status: haMaster, serr: "no peer is configured (admin.peer)", nopeer: true, noDrift: true, has: []string{"dmzctl ha peer setup"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, fake := observeServer(t, nil, nil)
			fake.mu.Lock()
			fake.status, fake.syncSt, fake.syncErr = tc.status, tc.sync, tc.serr
			fake.mu.Unlock()
			text, bad := call(t, s, "dmz_sync_status", map[string]any{})
			if bad {
				t.Fatalf("tool error: %s", text)
			}
			var got map[string]any
			if err := json.Unmarshal([]byte(text), &got); err != nil {
				t.Fatalf("%v: %s", err, text)
			}
			for k, v := range tc.want {
				if got[k] != v {
					t.Errorf("%s = %v, want %v", k, got[k], v)
				}
			}
			for _, w := range tc.has {
				if !strings.Contains(text, w) {
					t.Errorf("the answer lacks %q:\n%s", w, text)
				}
			}
			for _, w := range tc.hasNot {
				if strings.Contains(text, w) {
					t.Errorf("the answer has %q:\n%s", w, text)
				}
			}
			if d, ok := got["drift"].(map[string]any); ok == tc.noDrift {
				t.Errorf("drift present %v, want %v", ok, !tc.noDrift)
			} else if ok {
				var sd []string
				for _, x := range d["sections_differ"].([]any) {
					sd = append(sd, x.(string))
				}
				if strings.Join(sd, ",") != strings.Join(tc.differ, ",") {
					t.Errorf("sections_differ %v, want %v", sd, tc.differ)
				}
			}
			if p, ok := got["peer"].(map[string]any); ok {
				if p["reachable"] != tc.reachable || p["configured"] != !tc.nopeer {
					t.Errorf("peer %v, want reachable %v configured %v", p, tc.reachable, !tc.nopeer)
				}
			}
			fake.mu.Lock()
			hits := append([]string(nil), fake.hits...)
			fake.mu.Unlock()
			sawSync := false
			for _, h := range hits {
				if !strings.HasPrefix(h, "GET ") {
					t.Errorf("a read-only tool made a %s", h)
				}
				sawSync = sawSync || h == "GET /v1/sync/status"
			}
			if sawSync == tc.noSyncCall {
				t.Errorf("GET /v1/sync/status called %v, want %v (%v)", sawSync, !tc.noSyncCall, hits)
			}
		})
	}
}

// R-AI-10: the tool is listed without allow_apply, and its description tells the model how to read drift and never to suggest editing the standby.
func TestSyncStatus_RAI10_Description(t *testing.T) {
	var d string
	for _, x := range allTools {
		if x.Name == "dmz_sync_status" {
			if x.Apply {
				t.Error("dmz_sync_status is gated as an apply tool")
			}
			d = x.Description
		}
	}
	for _, w := range []string{"Read only", "drift", "primary", "dmzctl ha sync push", "Never suggest editing the standby"} {
		if !strings.Contains(d, w) {
			t.Errorf("the description lacks %q: %s", w, d)
		}
	}
	for _, x := range allTools {
		if strings.Contains(x.Name, "push") {
			t.Errorf("dmz-mcp has a push tool: %s", x.Name)
		}
	}
}
