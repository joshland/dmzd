// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// TestDHCPVIP_RDHCP15_SendersFromTheRuleset: the senders in the DHCP-to-VIP sets of the loaded ruleset (the JSON nft writes for a dynamic set with a
// timeout, as nft 1.x prints it) are exported as dmz_dhcp_to_vip_sender{kind,sender}; the counters come through dmz_nft_counter_packets_total like
// every named counter; an element of another set is not a sender.
func TestDHCPVIP_RDHCP15_SendersFromTheRuleset(t *testing.T) {
	const ruleset = `{"nftables":[{"metainfo":{}},` +
		`{"counter":{"family":"inet","name":"dhcp_relay_to_vip","table":"dmz","handle":9,"packets":4,"bytes":1200}},` +
		`{"set":{"family":"inet","name":"dhcp_relay_to_vip_src","table":"dmz","type":"ipv4_addr","handle":14,"size":1024,"flags":["timeout","dynamic"],"timeout":3600,"elem":[{"elem":{"val":"10.99.0.1","expires":3599}}]}},` +
		`{"set":{"family":"inet","name":"dhcp_client_to_vip_src","table":"dmz","type":"ipv4_addr","handle":15,"size":1024,"flags":["timeout","dynamic"],"timeout":3600,"elem":[{"elem":{"val":"10.20.0.150","expires":10}}]}},` +
		`{"set":{"family":"inet","name":"icmp4_src","table":"dmz","type":"ipv4_addr","elem":[{"elem":{"val":"10.20.0.9","expires":10}}]}}]}`
	run := &apply.FakeRunner{}
	run.On(`^nft -j list ruleset`, apply.Result{Stdout: ruleset})
	run.On(`^nft -j list counters`, apply.Result{Stdout: `{"nftables":[{"counter":{"family":"inet","name":"dhcp_relay_to_vip","table":"dmz","packets":4,"bytes":1200}}]}`})
	sn := (&Source{Run: run, Root: t.TempDir()}).Collect(context.Background())
	for _, c := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_dhcp_to_vip_sender", []string{"kind", "relay", "sender", "10.99.0.1"}, 1},
		{"dmz_dhcp_to_vip_sender", []string{"kind", "client", "sender", "10.20.0.150"}, 1},
		{"dmz_nft_counter_packets_total", []string{"name", "dhcp_relay_to_vip"}, 4},
	} {
		if v, ok := sn.Get(c.name, c.kv...); !ok || v != c.want {
			t.Errorf("%s %v = %v (found %v), want %v", c.name, c.kv, v, ok, c.want)
		}
	}
	if _, ok := sn.Get("dmz_dhcp_to_vip_sender", "sender", "10.20.0.9"); ok {
		t.Error("a meter set's element is not a DHCP sender")
	}
}
