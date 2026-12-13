// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestConntrackd_QHA59_ExternalCacheOnAVIPOrSharedPair is R-HA-12 and R-HA-9 under Q-HA-59 A (report-136): a VIP or shared-WAN pair keeps conntrackd's
// external cache, because without it the standby echoed every flow back and the active node lost live NAT entries (rig-1 run 1690: 0.875 % of new
// connections; run 1691 with conntrackd stopped: none). The MASTER step commits again, and BACKUP and FAULT shorten the kernel timers, which then hold
// this node's own flows only. A split-ha pair keeps no external cache (R-SPLIT-7: both nodes send).
func TestConntrackd_QHA59_ExternalCacheOnAVIPOrSharedPair(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-shared-wan", "gateway-bird-ha", "gateway-ha-6in4"} {
		m := renderExampleModel(t, ex)
		if conf := ctConfText(m); strings.Contains(conf, "DisableExternalCache") {
			t.Errorf("%s: conntrackd.conf disables the external cache (report-136):\n%s", ex, conf)
		}
		n := kaNotifyScript(m)
		if !strings.Contains(n, `if [ "$STATE" = MASTER ]; then $CT -c & CTPID=$!; fi`) || !strings.Contains(n, "    tm commit\n") {
			t.Errorf("%s: notify.sh does not commit the external cache on MASTER", ex)
		}
		for _, st := range []string{"\nBACKUP)", "\nFAULT)"} {
			b := n[strings.Index(n, st):]
			b = b[:strings.Index(b, ";;")]
			if !strings.Contains(b, "\n    $CT -t || log") {
				t.Errorf("%s: %s does not shorten the kernel timers:%s", ex, st, b)
			}
		}
	}
	for _, side := range []string{"primary", "secondary"} {
		_, p := renderSplit(t, side)
		if ct := splitFile(t, p, ctConf); !strings.Contains(ct, "DisableExternalCache on") {
			t.Errorf("split-ha %s: R-SPLIT-7 needs the peer's flows in the kernel table", side)
		}
	}
}

// TestNotify_RHA48_HealHasItsMark is the Q-HA-47 measurement: on an example with a lan -> wan NAT rule the MASTER step marks the end of the heal
// (`tm heal`) between the pivot's mark and the conntrackd mark, so the steps line splits the heal from conntrackd's -f, -R and -B.
func TestNotify_RHA48_HealHasItsMark(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-shared-wan"} {
		n := kaNotifyScript(renderExampleModel(t, ex))
		heal, mark, ct := strings.Index(n, "nat-heal --why"), strings.Index(n, "\n    tm heal\n"), strings.Index(n, "\ntm conntrackd\n")
		if heal < 0 || mark < heal || ct < mark {
			t.Errorf("%s: want the heal (%d), then tm heal (%d), then tm conntrackd (%d)", ex, heal, mark, ct)
		}
	}
}

// TestConntrackd_RHA12_PeerOwnLanAddressIgnored: with no external cache (Q-HA-47 1B) the standby's conntrackd writes the active node's entries into the standby's
// own kernel table. The standby's own traffic through the active node (R-SW-35) is such an entry, with its NAT, and a table entry rewrites the next packet of the same
// flow where it leaves the standby: the ping and every TCP retry left the standby's LAN port with the shared WAN address as source, and the active node dropped it
// (field unit dmzd-1 on 2.1.48; report-111). The active node therefore never sends an entry whose address is the peer's own LAN address (ha.peer_lan), beside its own.
func TestConntrackd_RHA12_PeerOwnLanAddressIgnored(t *testing.T) {
	for _, tc := range []struct{ ex, own, peer string }{
		{"gateway-ha-shared-wan", "10.20.0.2", "10.20.0.3"},
		{"gateway-ha-shared-wan-secondary", "10.20.0.3", "10.20.0.2"},
		{"gateway-ha-shared-wan-lab", "10.20.0.2", "10.20.0.3"},
	} {
		conf := ctConfText(renderExampleModel(t, tc.ex))
		ign := conf[strings.Index(conf, "Address Ignore"):]
		for _, a := range []string{tc.own, tc.peer} {
			if !strings.Contains(ign, "IPv4_address "+a+"\n") {
				t.Errorf("%s: Address Ignore lacks %s (own %s, peer %s):\n%s", tc.ex, a, tc.own, tc.peer, ign)
			}
		}
	}
}
