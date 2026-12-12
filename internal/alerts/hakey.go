// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// KeyMismatchFresh is how long after the last frame with another key the condition holds (the guard rewrites the file at most once a second).
const KeyMismatchFresh = 10 * time.Second

// KeyMismatchConds reads the split guard's record of a peer heard with another heartbeat key (/run/dmz/ha.keymismatch, Q-HA-54 A) and raises
// AL-HA-34 while it is fresh: the two nodes hold different sync keys, so neither believes the other; on the HA link the node that is not MASTER
// holds back its takeover (Q-HA-54 B), but the pair is not protected until the keys agree. No file, or an old one, gives nothing.
func KeyMismatchConds(status []byte, now time.Time) []Cond {
	var j struct {
		At    int64    `json:"at"`
		Paths []string `json:"paths"`
	}
	if json.Unmarshal(status, &j) != nil || j.At == 0 || now.Sub(time.Unix(j.At, 0)) > KeyMismatchFresh {
		return nil
	}
	return []Cond{{ID: "AL-HA-34", Class: Problem, Severity: "critical", Req: "R-ELECT-21",
		Reason: fmt.Sprintf("the peer is heard on %s but its heartbeat key differs from this node's ha.sync_key_file: the nodes do not trust each other's frames; copy the key from one node to the other (`dmzctl ha peer sync`) or finish the rotation",
			strings.Join(j.Paths, ", "))}}
}
