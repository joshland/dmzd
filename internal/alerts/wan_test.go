// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"strings"
	"testing"
)

// R-ALERT-10, Q-ALERT-4: AL-WAN-2 only on a node that should hold the DHCP WAN and has no lease; critical, after 30 s, the client's state in the reason.
func TestWANLeaseConds_RALERT10(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    WANLease
		want bool
	}{
		{"holder without a lease", WANLease{Wan: "wan0", Holder: true, Client: "dhcpcd-wan is inactive"}, true},
		{"holder with its lease", WANLease{Wan: "wan0", Holder: true, Lease: true}, false},
		{"a standby without the lease is normal", WANLease{Wan: "wan0"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := WANLeaseConds(tc.f)
			if (len(c) == 1) != tc.want {
				t.Fatalf("%+v", c)
			}
			if tc.want && (c[0].ID != "AL-WAN-2" || c[0].Severity != "critical" || c[0].Class != Problem || c[0].For != WANLeaseFor ||
				!strings.Contains(c[0].Reason, "dhcpcd-wan is inactive") || c[0].Subject != "wan0") {
				t.Errorf("%+v", c[0])
			}
		})
	}
}

// R-ALERT-11, Q-ALERT-4: AL-NET-9 per address, critical, debounced over a failover, naming the peer when the MAC is the peer's.
func TestDuplicateConds_RALERT11(t *testing.T) {
	if c := DuplicateConds(nil); len(c) != 0 {
		t.Fatalf("%+v", c)
	}
	c := DuplicateConds([]Duplicate{{Addr: "10.20.0.1", Iface: "lan0", MAC: "52:54:00:00:00:02", Peer: true}, {Addr: "198.51.100.140", Iface: "wan0", MAC: "02:00:00:00:00:09"}})
	if len(c) != 2 || c[0].ID != "AL-NET-9" || c[0].Subject != "10.20.0.1" || c[0].Severity != "critical" || c[0].For != DuplicateFor {
		t.Fatalf("%+v", c)
	}
	if !strings.Contains(c[0].Reason, "the HA peer") || strings.Contains(c[1].Reason, "the HA peer") || !strings.Contains(c[1].Reason, "02:00:00:00:00:09") {
		t.Errorf("%s | %s", c[0].Reason, c[1].Reason)
	}
}
