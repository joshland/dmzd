// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"net/netip"
	"strings"
	"testing"
)

// Q-HA-34: ha.wan_check.fall is the WAN check's fall in both places that judge the gateway. A VIP pair without the guard renders it in keepalived's
// dmz_wan_check (default 3, R-HA-3 item 3); a guarded pair's settings file carries it only when the document sets it, so a change reloads the guard and a
// pair that sets nothing renders the files it did.
func TestHAWanCheck_QHA34_FallReachesKeepalivedAndTheGuard(t *testing.T) {
	gw := netip.MustParseAddr("203.0.113.1")
	m := vipModel(t, "")
	m.Wan.Mode, m.Wan.Gateway = "gateway", &gw
	conf, _ := fileText(Render(m), "/etc/keepalived/keepalived.conf")
	if !strings.Contains(conf, "vrrp_script dmz_wan_check") || !strings.Contains(conf, "    fall 3\n") {
		t.Fatalf("unguarded pair, no key: want the script with fall 3:\n%s", conf)
	}
	five := int64(5)
	m.Ha.WanCheckFall = &five
	if conf, _ = fileText(Render(m), "/etc/keepalived/keepalived.conf"); !strings.Contains(conf, "    fall 5\n") {
		t.Errorf("ha.wan_check.fall 5 is not keepalived's fall:\n%s", conf)
	}

	g := vipModel(t, "/etc/dmz/ha/sync.key")
	g.Wan.Mode, g.Wan.Gateway = "gateway", &gw
	plain, _ := fileText(Render(g), "/etc/dmz/ha-guard.json")
	if strings.Contains(plain, "wan_check") {
		t.Fatalf("no key, but the settings file has it:\n%s", plain)
	}
	g.Ha.WanCheckFall = &five
	set, _ := fileText(Render(g), "/etc/dmz/ha-guard.json")
	if !strings.Contains(set, `"wan_check": {`) || !strings.Contains(set, `"fall": 5`) {
		t.Errorf("guarded pair: the settings file lacks the fall:\n%s", set)
	}
	if conf, _ = fileText(Render(g), "/etc/keepalived/keepalived.conf"); strings.Contains(conf, "vrrp_script dmz_wan_check") {
		t.Errorf("a guarded pair tracks the guard's verdict file, not a script:\n%s", conf)
	}
}
