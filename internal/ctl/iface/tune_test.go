// SPDX-License-Identifier: GPL-2.0-only

package iface

import (
	"reflect"
	"strings"
	"testing"
)

const ethtoolK = `Features for ens18:
rx-checksumming: on [fixed]
tx-checksumming: on
	tx-checksum-ipv4: off [fixed]
tcp-segmentation-offload: on
generic-segmentation-offload: on
generic-receive-offload: on
large-receive-offload: off [fixed]
rx-vlan-offload: off [fixed]
tx-vlan-offload: off [fixed]
rx-udp-gro-forwarding: off
`

const ethtoolG = `Ring parameters for ens18:
Pre-set maximums:
RX:		4096
TX:		4096
Current hardware settings:
RX:		256
TX:		256
`

// R-NET-16: ethtool's output is read by the -K names of the fixed list, with [fixed] apart, and the current rings (not the maximums).
func TestTune_RNET16_ParsesEthtool(t *testing.T) {
	on, fixed := parseFeatures(ethtoolK)
	if !on["gro"] || !on["tx"] || on["lro"] || on["rx-udp-gro-forwarding"] || !fixed["rx"] || fixed["tx"] || !fixed["lro"] {
		t.Errorf("features %v fixed %v", on, fixed)
	}
	if _, ok := on["tx-checksum-ipv4"]; ok {
		t.Error("a sub-feature outside the list was read")
	}
	if g := parseRings(ethtoolG); g != (rings{rx: 256, tx: 256, maxRX: 4096, maxTX: 4096}) {
		t.Errorf("rings %+v, want current 256/256 and maximums 4096/4096", g)
	}
}

// R-NET-16, Q-LINK-5 (confirm rollback): a configured feature is set; one the configuration no longer names goes back to the device's recorded
// value; [fixed] and unreported features and equal values make no step; rings likewise.
func TestTune_RNET16_SetsAndRestores(t *testing.T) {
	now, fixed := parseFeatures(ethtoolK)
	rec := nicRecord{Features: map[string]bool{"gro": true, "tso": true, "tx": true, "gso": true, "rx-udp-gro-forwarding": false}, RingRX: 256, RingTX: 256}
	now["tso"] = false // a previous apply turned it off; the configuration no longer names it
	steps, _ := tunePlan("ens18", map[string]bool{"gro": false, "rx-udp-gro-forwarding": true, "lro": true}, 1024, 0, rec, now, fixed, rings{256, 256, 4096, 4096})
	var got []string
	for _, s := range steps {
		got = append(got, strings.Join(s.argv, " ")+" | "+s.why)
	}
	want := []string{
		"ethtool -K ens18 gro off | gro=off (configured)",
		"ethtool -K ens18 tso on | tso=on (the device's own value)",
		"ethtool -K ens18 rx-udp-gro-forwarding on | rx-udp-gro-forwarding=on (configured)",
		"ethtool -G ens18 rx 1024 | ring rx 1024 (configured)",
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("plan:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	// the rollback: nothing configured any more, the device's values come back
	now2 := map[string]bool{"gro": false, "tso": true, "tx": true, "gso": true, "rx-udp-gro-forwarding": true}
	back, _ := tunePlan("ens18", map[string]bool{}, 0, 0, rec, now2, nil, rings{1024, 256, 4096, 4096})
	var got2 []string
	for _, s := range back {
		got2 = append(got2, strings.Join(s.argv, " "))
	}
	if w := []string{"ethtool -K ens18 gro on", "ethtool -K ens18 rx-udp-gro-forwarding off", "ethtool -G ens18 rx 256"}; !reflect.DeepEqual(got2, w) {
		t.Errorf("rollback plan %v, want %v", got2, w)
	}
}

// R-NET-16: the settings the unit passes; anything else is refused.
func TestTune_RNET16_Settings(t *testing.T) {
	set, rx, tx, bad := parseSettings([]string{"gro=off", "rx-udp-gro-forwarding=on", "ring-rx=4096", "ring-tx=512"})
	if bad != "" || set["gro"] || !set["rx-udp-gro-forwarding"] || rx != 4096 || tx != 512 {
		t.Errorf("%v %d %d %q", set, rx, tx, bad)
	}
	for _, b := range []string{"gro=yes", "sg=on", "ring-rx=0", "ring-rx=70000", "gro"} {
		if _, _, _, bad := parseSettings([]string{b}); bad != b {
			t.Errorf("%q accepted", b)
		}
	}
}

// R-NET-16 (owner, 2026-12-16: "Not all NICs support all fatures ... failure from the attempted setting neither causes a software fault nor a
// silent failre"): every configured setting gets an outcome. A [fixed] feature at another value, a feature the NIC does not have, a ring above
// its maximum or a NIC without settable rings is refused with the reason (and nothing is run for it); a [fixed] one already at the value is
// "already"; ethtool's refusal is "failed"; a change ethtool accepted that the NIC did not keep is "not-applied".
func TestTune_RNET16_EveryConfiguredSettingHasAnOutcome(t *testing.T) {
	now, fixed := parseFeatures(ethtoolK)
	delete(now, "gso") // this NIC does not report gso
	set := map[string]bool{"rx": false, "lro": false, "gso": false, "gro": false, "tso": false}
	steps, res := tunePlan("ens18", set, 8192, 512, nicRecord{}, now, fixed, rings{256, 256, 4096, 4096})
	got := map[string]string{}
	for _, r := range res {
		got[r.Setting] = r.State + ": " + r.Why
	}
	for k, w := range map[string]string{
		"rx=off":       "refused: the driver has it fixed on",
		"lro=off":      "already: the driver has it fixed off",
		"gso=off":      "refused: the NIC does not have this feature",
		"ring-rx=8192": "refused: above the NIC's maximum 4096",
	} {
		if got[k] != w {
			t.Errorf("%s: %q, want %q", k, got[k], w)
		}
	}
	var argv []string
	for _, s := range steps {
		argv = append(argv, strings.Join(s.argv, " "))
	}
	if w := []string{"ethtool -K ens18 gro off", "ethtool -K ens18 tso off", "ethtool -G ens18 tx 512"}; !reflect.DeepEqual(argv, w) {
		t.Errorf("steps %v, want %v (nothing for a refused setting)", argv, w)
	}
	// gro: ethtool refused; tso: accepted but the NIC kept it on; ring tx: applied
	after := map[string]bool{"gro": true, "tso": true}
	v := verify(steps, map[int]string{0: "ethtool: Operation not supported"}, after, rings{256, 512, 4096, 4096})
	gotv := map[string]string{}
	for _, r := range v {
		gotv[r.Setting] = r.State
	}
	if w := map[string]string{"gro=off": "failed", "tso=off": "not-applied", "ring-tx=512": "applied"}; !reflect.DeepEqual(gotv, w) {
		t.Errorf("verify %v, want %v", gotv, w)
	}
	if p := (TuneStatus{Results: append(res, v...)}).Problems(); len(p) != 5 {
		t.Errorf("problems %v: want rx, gso, ring-rx, gro and tso", p)
	}
	// a NIC without settable rings refuses a configured ring
	if _, r := tunePlan("ens18", nil, 1024, 0, nicRecord{}, now, fixed, rings{}); len(r) != 1 || r[0].State != "refused" || !strings.Contains(r[0].Why, "no settable rx ring") {
		t.Errorf("no rings: %+v", r)
	}
}
