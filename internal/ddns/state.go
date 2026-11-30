// SPDX-License-Identifier: GPL-2.0-only

package ddns

import (
	"encoding/json"
	"fmt"
	"sort"
	"time"
)

// StateFile is where `dmzctl ddns update` keeps each name's last update (R-DNS-27); the apply and the daemon read it (R-DNS-30).
const StateFile = "/var/lib/dmz/ddns.json"

// Entry is the last update of one name.
type Entry struct {
	IP     string `json:"ip"`
	When   int64  `json:"when"`
	OK     bool   `json:"ok"`
	Result string `json:"result"`
	Zone   string `json:"zone,omitempty"`
	// Conf is the settings the update was sent with (provider, zone, ttl, secret file): a name whose settings changed is sent again (Q-DNS-13).
	Conf string `json:"conf,omitempty"`
}

// ParseState reads the state file's content; a missing or unreadable file is an empty state.
func ParseState(b []byte) map[string]Entry {
	out := map[string]Entry{}
	_ = json.Unmarshal(b, &out)
	return out
}

// Since is the names updated at or after t, sorted, as "<name>: <ip> (<result>)" or "<name>: FAILED: <result>" lines (R-DNS-30: the apply prints them).
func Since(st map[string]Entry, t time.Time) []string {
	var names []string
	for n, e := range st {
		if e.When >= t.Unix() {
			names = append(names, n)
		}
	}
	sort.Strings(names)
	var out []string
	for _, n := range names {
		e := st[n]
		if e.OK {
			out = append(out, fmt.Sprintf("%s: %s (%s)", n, e.IP, e.Result))
		} else {
			out = append(out, fmt.Sprintf("%s: not updated to %s: %s", n, e.IP, e.Result))
		}
	}
	return out
}
