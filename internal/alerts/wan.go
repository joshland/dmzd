// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"fmt"
	"time"
)

// WANLease is what AL-WAN-2 (R-ALERT-10, Q-ALERT-4) looks at: the WAN is `dhcp`, and this node should hold it (standalone, a node of a VIP pair, or the
// MASTER of a shared-WAN pair: a standby without the lease is normal).
type WANLease struct {
	Wan    string // the WAN interface (the shared device on a shared-WAN pair)
	Holder bool   // this node should hold the WAN
	Lease  bool   // the WAN interface holds a global IPv4 address
	Client string // the DHCP client's state, for the reason ("dhcpcd-wan is inactive", "systemd-networkd")
}

// WANLeaseFor is how long a node that should hold a DHCP WAN may be without its lease before AL-WAN-2 fires: a renewal or a modem restart is shorter.
const WANLeaseFor = 30 * time.Second

// WANLeaseConds returns AL-WAN-2 when a node that should hold the DHCP WAN has no IPv4 lease on it (report-73: nothing said that the WAN had none).
func WANLeaseConds(f WANLease) []Cond {
	if !f.Holder || f.Lease {
		return nil
	}
	why := ""
	if f.Client != "" {
		why = " (" + f.Client + ")"
	}
	return []Cond{{ID: "AL-WAN-2", Subject: f.Wan, Class: Problem, Severity: "critical", For: WANLeaseFor, Req: "R-ALERT-10",
		Reason: fmt.Sprintf("the WAN %s is set to DHCP and this node should hold it, but it has no IPv4 lease%s: no internet through this box. "+
			"Check the cable and the modem, and whether the provider blocked the MAC; dmzctl doctor", f.Wan, why)}}
}

// Duplicate is one address of this node that another MAC answers for (AL-NET-9, R-ALERT-11).
type Duplicate struct {
	Addr  string // the address
	Iface string // where this node holds it
	MAC   string // the other MAC that answered
	Peer  bool   // the MAC is the HA peer's: both nodes hold the address
}

// DuplicateFor debounces AL-NET-9 over a failover, when the old holder answers for a moment: the check runs every 15 s, so two checks in a row must see it.
const DuplicateFor = 20 * time.Second

// DuplicateConds returns AL-NET-9 for every address of this node that another MAC answers for (report-73: the LAN gateway and the public WAN address were
// up on two boxes, and the provider blocked the uplink).
func DuplicateConds(ds []Duplicate) []Cond {
	var out []Cond
	for _, d := range ds {
		who := "another machine (" + d.MAC + ")"
		if d.Peer {
			who = "the HA peer (" + d.MAC + "): both nodes hold it"
		}
		out = append(out, Cond{ID: "AL-NET-9", Subject: d.Addr, Class: Problem, Severity: "critical", For: DuplicateFor, Req: "R-ALERT-11",
			Reason: fmt.Sprintf("the address %s of this node on %s is also answered by %s. Clients and the provider see one address on two MACs; "+
				"on a WAN the provider may block the uplink. Find the other holder and stop it (an HA pair: dmzctl ha status on both)", d.Addr, d.Iface, who)})
	}
	return out
}
