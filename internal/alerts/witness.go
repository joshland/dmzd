// SPDX-License-Identifier: GPL-2.0-only

package alerts

import "time"

// WitnessHold is how long the witness must stay silent before AL-WIT-1 and AL-WIT-2 fire: more than a few lost datagrams and a witness restart (Q-LEASE-6).
const WitnessHold = 15 * time.Second

// WitnessView is what the alert engine needs of a node's lease state (the `witness` object of the guard's status, R-SW-29, Q-LEASE-6).
type WitnessView struct {
	Configured bool // ha.witness_lease is set
	Active     bool // this node holds the role
	Reachable  bool // the witness answered within the reach window
	Refused    bool // the witness is up and refused this node (a stale epoch, or another node holds the lease)
}

// WitnessConds returns AL-WIT-1 and AL-WIT-2 (R-SW-29, Q-LEASE-6): a witness failure never takes the WAN down, but the pair must be told that its certainty is gone.
//
//   - AL-WIT-1, on either node: the witness does not answer. The holder keeps its role and the WAN on the peer's heartbeat and the LAN (Q-LEASE-6 rule 1).
//   - AL-WIT-2, on the standby: automatic failover is impossible while the witness is unreachable; if the active node dies the standby stays dark until an admin forces
//     the takeover (`dmzctl ha takeover --force`, 11.14).
//
// A refusing witness is reachable and says so: it raises neither (the node fences, and the guard's status says why).
func WitnessConds(v WitnessView) []Cond {
	if !v.Configured || v.Reachable || v.Refused {
		return nil
	}
	out := []Cond{{ID: "AL-WIT-1", Class: Problem, Severity: "warning", For: WitnessHold, Req: "R-SW-29",
		Reason: "this node cannot reach the lease witness: the active node keeps the WAN while the peer or the LAN is alive (Q-LEASE-6), but a lone failure of the active node will not be taken over by itself; check the witness host and `dmzd-witness.service`"}}
	if !v.Active {
		out = append(out, Cond{ID: "AL-WIT-2", Class: Problem, Severity: "critical", For: WitnessHold, Req: "R-SW-29",
			Reason: "automatic failover is impossible: this standby cannot reach the witness, so if the active node dies this node stays dark; bring the witness back, or force the takeover on this node once the other is known to be down (`dmzctl ha takeover --force`, 11.14)"})
	}
	return out
}
