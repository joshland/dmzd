// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"strings"
	"testing"
)

func llUpState() []LLState {
	return []LLState{{Iface: "ha0", Up: true, LastSeen: 1700000000.5, PeerLL: "fe80::2"}}
}
func llDownState() []LLState {
	return []LLState{{Iface: "ha0", Reason: "no heartbeat yet"}, {Iface: "ha1", Reason: "no heartbeat yet"}}
}

func TestObs_QHA9_RSW24_LLPathCountsAsAlivePeer(t *testing.T) {
	for _, c := range []struct {
		name  string
		o     Obs
		class string
	}{
		{"LL alone: v4 transport (VRRP) lost, peer alive", Obs{LL: llUpState()}, "link_down"},
		{"LL down, LAN up", Obs{LL: llDownState(), LANPing: true}, "link_down"},
		{"all paths down", Obs{LL: llDownState()}, "dead"},
		{"mode v4, nothing", Obs{}, "dead"},
		{"mode v4, ICMP on the HA link", Obs{HAPing: true}, "up"},
	} {
		if got := c.o.Class(); got != c.class {
			t.Errorf("%s: class %s, want %s", c.name, got, c.class)
		}
	}
}

func TestRuntime_QHA9_RSW24_AStandbyNeverBecomesActiveBesideALiveLLPath(t *testing.T) {
	m := readyMachine(t, "secondary")
	run1(m, 4, 10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	// ICMP and /state (v4, VRRP's transport) are gone but the LL path hears the peer: held, never active beside it (run 100, L4).
	run1(m, 11, 14, Obs{LL: llUpState(), LANPing: true, VRRP: "BACKUP"})
	at(t, m, "link_down", true)
	m = readyMachine(t, "secondary")
	run1(m, 4, 10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	run1(m, 11, 14, Obs{LL: llUpState(), VRRP: "BACKUP"})
	at(t, m, "link_down", true)
	m = readyMachine(t, "secondary")
	run1(m, 4, 10, Obs{Peer: peerActive(), VRRP: "BACKUP"})
	// every path down and the peer alive only on the LAN: link down, as before.
	run1(m, 15, 16, Obs{LL: llDownState(), LANPing: true, VRRP: "BACKUP"})
	at(t, m, "link_down", true)
}

func TestStatus_QHA9_RSW24_LLPathsOnlyInLinkLocalMode(t *testing.T) {
	g := newTestGuard(t, "primary").guard
	v4 := g.StatusJSON(Obs{}, 100)
	if strings.Contains(v4, "ll_paths") {
		t.Fatalf("v4 status has ll_paths: %s", v4)
	}
	got := g.StatusJSON(Obs{LL: append(llUpState(), llDownState()[0])}, 100)
	want := `"ll_paths": [{"interface": "ha0", "up": true, "last_seen": 1700000000.5, "peer_ll": "fe80::2", "drops": 0, "reason": ""}, ` +
		`{"interface": "ha0", "up": false, "last_seen": null, "peer_ll": null, "drops": 0, "reason": "no heartbeat yet"}]}`
	if !strings.HasSuffix(got, want) {
		t.Fatalf("status %s", got)
	}
}
