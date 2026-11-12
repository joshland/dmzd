// SPDX-License-Identifier: GPL-2.0-only

package pairing

import "fmt"

// ProtocolVersion is the pair protocol version of this build (R-HA-31, Q-HA-19): the version of what two nodes of a pair say to each other over the peer API
// (sync, key pull, pair-facts). Bump it when that exchange changes in a way an older node cannot follow. A node that predates it reports nothing, which reads as 0.
const ProtocolVersion = 1

// ProtocolHeader carries the sender's pair protocol version on every call a node makes to its peer.
const ProtocolHeader = "X-DMZ-Pair"

// SkewError is the refusal of a sync because the two nodes' pair protocol versions are more than one apart.
type SkewError struct{ Local, Peer int }

func (e *SkewError) Error() string {
	newer := "this node"
	if e.Peer > e.Local {
		newer = "the peer"
	}
	return fmt.Sprintf("pair protocol skew: this node speaks pair protocol %d and the peer %d; a pair may run versions N and N-1 only, and %s is more than one version ahead. "+
		"Nothing was changed. Upgrade the other node (backup first, in maintenance: HA-SETUP.md, upgrade) before syncing", e.Local, e.Peer, newer)
}

// CheckWindow is nil when the peer's pair protocol version is within one of local's (N and N-1 from the newer node's side), else a *SkewError.
func CheckWindow(local, peer int) error {
	if d := local - peer; d > 1 || d < -1 {
		return &SkewError{Local: local, Peer: peer}
	}
	return nil
}

// VersionsDiffer says whether the two nodes run different dmzd builds: the plan hash includes the dmzd version (Q-APPLY-5), so the shared sections cannot be compared as
// "the same" while this is true and the drift alarm is held back. A peer that reports no version (a node that predates R-HA-31) differs.
func VersionsDiffer(localVersion string, localProto int, peerVersion string, peerProto int) bool {
	return localVersion != peerVersion || localProto != peerProto
}
