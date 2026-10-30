// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func write(t *testing.T, root, p, v string) {
	t.Helper()
	full := filepath.Join(root, p)
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(v), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestCollect(t *testing.T) {
	root := t.TempDir()
	write(t, root, "/sys/class/net/wan0/carrier", "1\n")
	write(t, root, "/sys/class/net/wan0/statistics/rx_bytes", "1000\n")
	write(t, root, "/sys/class/net/lan0/carrier", "0\n")
	write(t, root, "/proc/sys/net/netfilter/nf_conntrack_count", "42\n")
	write(t, root, "/proc/sys/net/netfilter/nf_conntrack_max", "65536\n")
	write(t, root, "/run/dmz/ha.state", "MASTER\n")
	run := &apply.FakeRunner{}
	run.On(`^systemctl is-active nftables dnsdist`, apply.Result{Stdout: "active\ninactive\n"})
	run.On(`^nft -j list counters`, apply.Result{Stdout: `{"nftables":[{"metainfo":{}},{"counter":{"family":"inet","name":"ha_leak","table":"dmz","packets":3,"bytes":300}}]}`})
	run.On(`^wg show all dump`, apply.Result{Stdout: "wgadm-lan\tPRIV\tPUBLICKEY\t51900\toff\n" +
		"wgadm-lan\tABCDEFGHIJKLMNOP\t(none)\t10.0.0.2:51900\tfd00::2/128\t1700000000\t11\t22\t25\n"})
	now := time.Unix(1700000100, 0)
	src := &Source{Run: run, Root: root, Version: "9.9.9", Now: func() time.Time { return now },
		Links:   func() []string { return []string{"wan0", "lan0", "gone0"} },
		Units:   func() []string { return []string{"nftables", "dnsdist"} },
		Pending: func() *apply.Pending { return &apply.Pending{Deadline: now.Add(90 * time.Second)} }}
	sn := src.Collect(context.Background())
	for _, tc := range []struct {
		name string
		kv   []string
		want float64
	}{
		{"dmz_up", nil, 1}, {"dmz_link_carrier", []string{"iface", "wan0"}, 1}, {"dmz_link_carrier", []string{"iface", "lan0"}, 0},
		{"dmz_link_present", []string{"iface", "gone0"}, 0}, {"dmz_link_rx_bytes_total", []string{"iface", "wan0"}, 1000},
		{"dmz_conntrack_entries", nil, 42}, {"dmz_conntrack_max", nil, 65536}, {"dmz_ha_state", []string{"state", "MASTER"}, 1}, {"dmz_ha_state", []string{"state", "BACKUP"}, 0},
		{"dmz_service_active", []string{"unit", "nftables"}, 1}, {"dmz_service_active", []string{"unit", "dnsdist"}, 0},
		{"dmz_nft_counter_packets_total", []string{"name", "ha_leak"}, 3},
		{"dmz_wg_peer_latest_handshake_seconds", []string{"peer", "ABCDEFGH"}, 1700000000}, {"dmz_wg_peer_transmit_bytes_total", []string{"iface", "wgadm-lan"}, 22},
		{"dmz_apply_pending", nil, 1}, {"dmz_apply_pending_seconds_left", nil, 90},
	} {
		if got, ok := sn.Get(tc.name, tc.kv...); !ok || got != tc.want {
			t.Errorf("%s%v = %v (found %v), want %v", tc.name, tc.kv, got, ok, tc.want)
		}
	}
	if _, ok := sn.Get("dmz_link_carrier", "iface", "gone0"); ok {
		t.Error("a missing interface has no carrier sample")
	}
}

func TestTextFormat(t *testing.T) {
	sn := &Snapshot{Samples: []Sample{{"dmz_link_carrier", []Label{{"iface", `we"ird\x`}}, 1}, {"dmz_nft_counter_packets_total", nil, 2.5}}}
	txt := sn.Text()
	for _, want := range []string{"# TYPE dmz_link_carrier gauge", "# TYPE dmz_nft_counter_packets_total counter", `dmz_link_carrier{iface="we\"ird\\x"} 1`, "dmz_nft_counter_packets_total 2.5"} {
		if !strings.Contains(txt, want) {
			t.Errorf("lacks %q:\n%s", want, txt)
		}
	}
}

func TestMissingSourcesAreSkipped(t *testing.T) {
	sn := (&Source{Run: &apply.FakeRunner{Default: apply.Result{Code: 1}}, Root: t.TempDir(), Version: "x"}).Collect(context.Background())
	if _, ok := sn.Get("dmz_conntrack_entries"); ok {
		t.Error("unreadable conntrack should leave no sample")
	}
	if v, ok := sn.Get("dmz_up"); !ok || v != 1 {
		t.Error("dmz_up is always there")
	}
}
