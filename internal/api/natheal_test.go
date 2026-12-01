// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/metrics"
)

// R-NAT-9. TestNatHeal_RNAT9_TheDaemonHealsWhenTheCounterRises: the daemon's rule reads the conntrack table at its first look and when the nat_leak counter
// rose (the interval: TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises), deletes the entries that leave the WAN without NAT (only those) and logs one dmz-nat line; a steady counter runs nothing.
func TestNatHeal_RNAT9_TheDaemonHealsWhenTheCounterRises(t *testing.T) {
	s, _ := haNode(t, "node-a.yml")
	run := &apply.FakeRunner{}
	run.On(`^conntrack -L -o extended$`, apply.Result{Stdout: "ipv4 2 udp 17 29 src=10.20.0.50 dst=198.51.100.7 sport=51820 dport=51820 [UNREPLIED] src=198.51.100.7 dst=10.20.0.50 sport=51820 dport=51820 mark=0 use=1\n" +
		"ipv4 2 udp 17 29 src=10.20.0.51 dst=198.51.100.7 sport=4000 dport=53 src=198.51.100.7 dst=203.0.113.3 sport=53 dport=4000 mark=0 use=1\n"})
	run.On(`^ip -j route get `, apply.Result{Stdout: `[{"dst":"198.51.100.7","gateway":"203.0.113.1","dev":"wan0"}]`})
	s.run = run
	rule := s.natHealRule()
	snap := func(n float64) *metrics.Snapshot {
		return &metrics.Snapshot{Time: time.Now(), Samples: []metrics.Sample{{Name: "dmz_nft_counter_packets_total", Labels: []metrics.Label{{K: "name", V: "nat_leak"}}, Value: n}}}
	}
	count := func(prefix string) int {
		n := 0
		for _, l := range run.Log {
			if strings.HasPrefix(l, prefix) {
				n++
			}
		}
		return n
	}
	rule(snap(0), nil) // the first look
	if count("conntrack -L") != 1 || count("conntrack -D") != 1 || count("logger -t dmz-nat") != 1 {
		t.Fatalf("first look: %v", run.Log)
	}
	if !strings.Contains(strings.Join(run.Log, "\n"), "conntrack -D -p udp -s 10.20.0.50 -d 198.51.100.7 -q 10.20.0.50 --sport 51820 --dport 51820") {
		t.Errorf("deleted the wrong entry: %v", run.Log)
	}
	rule(snap(0), nil)
	if count("conntrack -L") != 1 {
		t.Errorf("a steady counter ran the heal (a rise is TestWatch_RNAT9_HealsAtStartAndWhenTheCounterRises): %v", run.Log)
	}
}
