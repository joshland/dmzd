// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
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
	run.On(`^ip netns list`, apply.Result{Stdout: "vpn-rw (id: 0)\n"})
	run.On(`^ip netns exec vpn-rw wg show all dump`, apply.Result{Stdout: "wg-rw\tPRIV\tPUB\t51820\toff\n" +
		"wg-rw\tQRSTUVWXYZ012345\t(none)\t192.0.2.9:51820\t10.9.0.2/32\t1700000090\t500\t700\t25\n" +
		"wg-rw\tZZZZYYYYXXXX0000\t(none)\t(none)\t10.9.0.3/32\t0\t0\t0\t25\n"})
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
		// R-IPSEC-17: the tunnels of a VPN namespace, in the family shared with IPsec
		{"dmz_vpn_tunnel_up", []string{"tunnel", "wg-rw", "peer", "QRSTUVWX", "namespace", "vpn-rw", "kind", "wireguard"}, 1},
		{"dmz_vpn_tunnel_up", []string{"peer", "ZZZZYYYY"}, 0},
		{"dmz_vpn_tunnel_bytes_total", []string{"peer", "QRSTUVWX", "direction", "in"}, 500},
		{"dmz_vpn_tunnel_bytes_total", []string{"peer", "QRSTUVWX", "direction", "out"}, 700},
		{"dmz_vpn_tunnel_sa_age_seconds", []string{"peer", "QRSTUVWX"}, 10},
		{"dmz_wg_peer_receive_bytes_total", []string{"peer", "QRSTUVWX", "namespace", "vpn-rw"}, 500},
		{"dmz_vpn_tunnel_up", []string{"tunnel", "wgadm-lan"}, 1}, // the main namespace's peer: its handshake is 100 s old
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

// R-IPSEC-17: packets per WireGuard interface, a rekey when the handshake changes between collections, and the round trip of a probe through a tunnel.
func TestCollect_RIPSEC17_WireGuardPacketsRekeysAndRTT(t *testing.T) {
	run := &apply.FakeRunner{}
	var mu sync.Mutex
	hs := "1700000090"
	run.OnFunc(`^ip netns exec vpn-rw wg show all dump`, func() apply.Result {
		mu.Lock()
		defer mu.Unlock()
		return apply.Result{Stdout: "wg-rw\tPRIV\tPUB\t51820\toff\nwg-rw\tQRSTUVWXYZ012345\t(none)\t192.0.2.9:51820\t10.9.0.2/32,10.50.0.0/24\t" + hs + "\t5\t7\t25\n"}
	})
	run.On(`^ip netns list`, apply.Result{Stdout: "vpn-rw (id: 0)\n"})
	run.On(`^ip netns exec vpn-rw ip -j -s link show type wireguard`, apply.Result{Stdout: `[{"ifname":"wg-rw","stats64":{"rx":{"packets":11},"tx":{"packets":13}}}]`})
	run.On(`^ip netns exec vpn-rw ping -c 1 -W 1 -I wg-rw 10.9.0.2$`, apply.Result{Stdout: "64 bytes from 10.9.0.2: icmp_seq=1 ttl=64 time=0.412 ms\n"})
	src := &Source{Run: run, Root: t.TempDir(), Version: "9.9.9", Now: func() time.Time { return time.Unix(1700000100, 0) }}
	k := []string{"tunnel", "wg-rw", "kind", "wireguard", "peer", "QRSTUVWX", "namespace", "vpn-rw"}
	sn := src.Collect(context.Background())
	if v, ok := sn.Get("dmz_vpn_tunnel_packets_total", "tunnel", "wg-rw", "direction", "out"); !ok || v != 13 {
		t.Errorf("packets out = %v %v", v, ok)
	}
	if v, ok := sn.Get("dmz_vpn_tunnel_rekeys_total", k...); !ok || v != 0 {
		t.Errorf("first sight must count no rekey: %v %v", v, ok)
	}
	if _, ok := sn.Get("dmz_vpn_tunnel_rtt_seconds", k...); ok {
		t.Error("no round trip before the first background probe")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		sn = src.Collect(context.Background())
		if v, ok := sn.Get("dmz_vpn_tunnel_rtt_seconds", k...); ok {
			if v < 0.0004 || v > 0.0005 {
				t.Errorf("rtt = %v", v)
			}
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the background probe never gave a round trip")
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	hs = "1700000095"
	mu.Unlock()
	sn = src.Collect(context.Background())
	if v, _ := sn.Get("dmz_vpn_tunnel_rekeys_total", k...); v != 1 {
		t.Errorf("a new handshake is one rekey: %v", v)
	}
}

func TestHostAddr_RIPSEC17_OnlyASingleHostIsProbed(t *testing.T) {
	for in, want := range map[string]string{"10.9.0.2/32": "10.9.0.2", "10.50.0.0/24,10.9.0.7/32": "10.9.0.7", "10.50.0.0/24": "", "fd00::2/128": "fd00::2", "(none)": ""} {
		if got := hostAddr(in); got != want {
			t.Errorf("hostAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
