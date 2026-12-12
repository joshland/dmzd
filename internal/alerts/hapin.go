// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"encoding/json"
	"fmt"
)

// PinConds reads the guard's pin status (/run/dmz/ha.pin, R-HA-58) and raises AL-HA-33 when a file a VRRP transition runs is not held in
// memory: with a cold cache and a hung disk the failover's scripts would stall at it (Q-HA-55). The alert engine and `dmzctl doctor` both call
// it. No file, or a status that is not JSON, gives nothing (a node without a guard, or without the list).
func PinConds(status []byte) []Cond {
	var j struct {
		Files  int `json:"files"`
		Failed []struct {
			Path  string `json:"path"`
			Error string `json:"error"`
		} `json:"failed"`
	}
	if json.Unmarshal(status, &j) != nil || len(j.Failed) == 0 {
		return nil
	}
	f := j.Failed[0]
	return []Cond{{ID: "AL-HA-33", Class: Problem, Severity: "warning", Req: "R-HA-58",
		Reason: fmt.Sprintf("%d files a failover runs are not held in memory (first: %s: %s; %d held): with a cold page cache and a hung disk the takeover's scripts can stall there; install the missing program or see `journalctl -u dmz-ha-guard`",
			len(j.Failed), f.Path, f.Error, j.Files)}}
}
