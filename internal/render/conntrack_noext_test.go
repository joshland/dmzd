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
