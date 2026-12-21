// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
)

// R-HA-25 class wan, R-HA-33: in a guarded VIP pair with a gateway WAN the guard pings the gateway and damps it, and keepalived tracks the file the guard
// writes (at the weight the script had) instead of running its own ping; without the key (no guard) the script stays.
func TestVipGuard_RHA25_WanVerdictIsATrackFile(t *testing.T) {
	ka, _ := fileText(Render(vipModel(t, "/etc/dmz/ha/sync.key")), "/etc/keepalived/keepalived.conf")
	for _, want := range []string{"track_file dmz_wan {", `file "/run/dmz/ha.wan"`, "weight -60", "init_file 0", "        dmz_maint\n        dmz_held\n        dmz_hold\n        dmz_wan\n"} {
		if !strings.Contains(ka, want) {
			t.Errorf("keepalived.conf lacks %q:\n%s", want, ka)
		}
	}
	if strings.Contains(ka, "dmz_wan_check") || strings.Contains(ka, "vrrp_script") {
		t.Errorf("the gateway ping runs twice (script and guard):\n%s", ka)
	}
	plain, _ := fileText(Render(vipModel(t, "")), "/etc/keepalived/keepalived.conf")
	if !strings.Contains(plain, "vrrp_script dmz_wan_check") || strings.Contains(plain, "dmz_wan {") {
		t.Errorf("a pair without a guard keeps the script:\n%s", plain)
	}
}
