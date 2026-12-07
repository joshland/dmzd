// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// TestConntrackd_RHA12_NoExternalCache is R-HA-12 and R-HA-9 under Q-HA-47 1B: conntrackd writes the peer's entries straight into the kernel table, so a takeover has nothing to
// commit; the MASTER step runs no `conntrackd -c`, and the kernel timers are shortened only when the node leaves MASTER (a FAULT, or a BACKUP reached
// from FAULT, would otherwise shorten the dead peer's flows and lose the idle ones, as report-81 did).
func TestConntrackd_RHA12_NoExternalCache(t *testing.T) {
	for _, ex := range []string{"gateway-ha-vpn", "gateway-ha-shared-wan", "gateway-bird-ha", "gateway-ha-6in4"} {
		m := renderExampleModel(t, ex)
		conf := ctConfText(m)
		if !strings.Contains(conf, "DisableExternalCache on") {
			t.Errorf("%s: conntrackd.conf without DisableExternalCache on", ex)
		}
		n := kaNotifyScript(m)
		if strings.Contains(n, "$CT -c") {
			t.Errorf("%s: notify.sh still commits the external cache", ex)
		}
		fault := n[strings.Index(n, "\nFAULT)"):]
		fault = fault[:strings.Index(fault, ";;")]
		if strings.Contains(fault, "$CT -t") && !strings.Contains(fault, `[ "$PREV" = MASTER ] && { $CT -t`) {
			t.Errorf("%s: FAULT shortens the kernel timers without leaving MASTER:%s", ex, fault)
		}
		backup := n[strings.Index(n, "\nBACKUP)"):]
		backup = backup[:strings.Index(backup, ";;")]
		if !strings.Contains(backup, `[ "$PREV" = MASTER ] && { $CT -t`) {
			t.Errorf("%s: BACKUP shortens the kernel timers without leaving MASTER:%s", ex, backup)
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
