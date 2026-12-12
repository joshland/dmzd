// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

const splitExample = "../../internal/render/testdata/split-ha-primary/gateway.yml" // newEnv joins it under reference/examples

const ipJSplitOwn = `[
 {"ifname": "wan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "203.0.113.2", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.3", "prefixlen": 29}]},
 {"ifname": "lan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "10.30.0.1", "prefixlen": 24}, {"family": "inet", "local": "10.30.0.2", "prefixlen": 24}]},
 {"ifname": "ha0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "192.168.255.1", "prefixlen": 30}]}
]`

const ipJSplitBoth = `[
 {"ifname": "wan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "203.0.113.2", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.3", "prefixlen": 29}, {"family": "inet", "local": "203.0.113.4", "prefixlen": 29}]},
 {"ifname": "lan0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "10.30.0.1", "prefixlen": 24}, {"family": "inet", "local": "10.30.0.2", "prefixlen": 24}, {"family": "inet", "local": "10.30.0.3", "prefixlen": 24}]},
 {"ifname": "ha0", "operstate": "UP", "addr_info": [{"family": "inet", "local": "192.168.255.1", "prefixlen": 30}]}
]`

// R-SPLIT-8. TestStatus_RSPLIT8_ShowsTheSliceOwners: `dmzctl ha status` of a split-ha node lists every slice with its owner, whether this node carries it (the notify script's
// record, else the addresses on the host) and says so when a slice is not on the node that owns it.
func TestStatus_RSPLIT8_ShowsTheSliceOwners(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ip    string
		files map[string]string
		want  []string
		not   []string
	}{
		{"each node carries its own slice", ipJSplitOwn, map[string]string{"run/dmz/ha.slice.a": "MASTER\n", "run/dmz/ha.slice.b": "BACKUP\n", "run/dmz/ha.state": "MASTER\n"},
			[]string{"slices\n", "  a        owner primary   carried here (MASTER)\n", "  b        owner secondary carried by the peer (BACKUP)\n", "10.30.0.3/24 lan0, 203.0.113.4/29 wan"},
			[]string{"failback is manual", "takes it back"}},
		{"the peer's slice carried here", ipJSplitBoth, map[string]string{"run/dmz/ha.slice.a": "MASTER\n", "run/dmz/ha.slice.b": "MASTER\n", "run/dmz/ha.state": "MASTER\n"},
			[]string{"  b        owner secondary carried here (MASTER)  (the peer's slice, carried here: the owner takes it back 300 s after it is ready, R-SPLIT-5)\n"}, nil},
		{"this node's own slice carried by the peer", ipJSplitOwn, map[string]string{"run/dmz/ha.slice.a": "BACKUP\n", "run/dmz/ha.slice.b": "BACKUP\n", "run/dmz/ha.state": "BACKUP\n"},
			[]string{"  a        owner primary   carried by the peer (BACKUP)  (this node's own slice, carried by the peer: the owner takes it back 300 s after it is ready, R-SPLIT-5)\n"}, nil},
		{"the peer heard with another key (Q-HA-54 A)", ipJSplitOwn, map[string]string{"run/dmz/ha.slice.a": "MASTER\n", "run/dmz/ha.slice.b": "BACKUP\n",
			"run/dmz/ha.keymismatch": fmt.Sprintf(`{"at": %d, "paths": ["ha0", "lan0"]}`, time.Now().Unix())},
			[]string{"KEY MISMATCH  the peer is heard on ha0, lan0 but its heartbeat key differs", "(AL-HA-34)\n"}, nil},
		{"an old key mismatch record says nothing", ipJSplitOwn, map[string]string{"run/dmz/ha.keymismatch": `{"at": 1, "paths": ["ha0"]}`},
			nil, []string{"KEY MISMATCH"}},
		{"no state files: inferred from the addresses", ipJSplitOwn, nil,
			[]string{"  a        owner primary   carried here (no state yet)\n", "  b        owner secondary carried by the peer (no state yet)\n"}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t, splitExample)
			e.haRunner(tc.ip)
			for f, s := range tc.files {
				e.write(f, s)
			}
			if rc := e.ctl("status"); rc != 0 {
				t.Fatalf("rc %d %s", rc, e.err)
			}
			out := e.out.String()
			for _, w := range tc.want {
				if !strings.Contains(out, w) {
					t.Errorf("status lacks %q:\n%s", w, out)
				}
			}
			for _, n := range tc.not {
				if strings.Contains(out, n) {
					t.Errorf("status has %q:\n%s", n, out)
				}
			}
		})
	}
}
