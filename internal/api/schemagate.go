// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"fmt"
	"net/http"
	"strconv"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The pair's schema gate (Q-CFG-19 point 4, R-CFG-68): two nodes whose configurations are at different schema numbers do not sync. The layout of
// the files differs between them, so neither may write the other's; the sync waits, on both sides, until the lower node is migrated (`dmzctl migrate
// upgrade`, which the package's post-upgrade runs), and resumes by itself when the numbers agree. HA itself (keepalived, conntrackd, the guard) never
// reads the other node's files and runs on.

// SchemaHeader carries the sender's schema number on every call to the peer; a node that predates it sends none, which reads as schema 2.
const SchemaHeader = "X-DMZ-Schema"

// schemaLatest is config.SchemaLatest, the newest schema this dmzd reads.
const schemaLatest = config.SchemaLatest

// peerSchemaDefault is the schema of a peer that does not say (a build before R-CFG-68): those were all at schema 2.
const peerSchemaDefault = 2

// SchemaSkewError is the refusal: this node's schema and the peer's.
type SchemaSkewError struct{ Local, Peer int64 }

func (e *SchemaSkewError) Error() string {
	low := e.Local
	where := "this node"
	if e.Peer < e.Local {
		low, where = e.Peer, "the peer"
	}
	return fmt.Sprintf("schema skew: this node's configuration is schema %d, the peer's schema %d: the sync is paused until both are the same; "+
		"on %s (schema %d) run `dmzctl migrate upgrade` (upgrade dmzd there first if it does not know schema %d) (R-CFG-68, Q-CFG-19)",
		e.Local, e.Peer, where, low, max(e.Local, e.Peer))
}

// CheckSchema is nil when both schemas are the same; a peer that sent none (0) is schema 2. A node at schema 1 (or one whose configuration cannot be
// read, 0) is not gated, on either side: HA needs schema 2 (R-HA-32), so it has no pair layout to keep apart.
func CheckSchema(local, peer int64) error {
	if local < 2 || peer == 1 {
		return nil
	}
	if peer == 0 {
		peer = peerSchemaDefault
	}
	if local == peer {
		return nil
	}
	return &SchemaSkewError{Local: local, Peer: peer}
}

// schemaVersion is the schema of this node's configuration on disk: absent is 1; 0 when it cannot be read (the caller's own read fails then too).
func (s *Service) schemaVersion() int64 {
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return 0
	}
	return schemaOfDoc(b)
}

func schemaOfDoc(b []byte) int64 {
	v, err := config.Parse(b)
	if err != nil {
		return 0
	}
	m, ok := v.(*config.Map)
	if !ok {
		return 1
	}
	sv, has := m.Get("schema_version")
	if !has {
		return 1
	}
	n, _ := sv.(int64)
	return n
}

// CheckPeerSchema is nil when the sender's schema (the X-DMZ-Schema header; absent: schema 2) is this node's.
func (s *Service) CheckPeerSchema(r *http.Request) error {
	pv, _ := strconv.ParseInt(r.Header.Get(SchemaHeader), 10, 64)
	return CheckSchema(s.schemaVersion(), pv)
}
