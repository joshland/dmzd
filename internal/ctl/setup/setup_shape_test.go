// SPDX-License-Identifier: GPL-2.0-only

package setup

import (
	"bytes"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// R-CLI-65: the shape is always asked; shared on a static or bird WAN.

// staticHead is sharedHead with a static WAN (address, gateway, dns).
func staticHead() []string {
	a := append([]string(nil), sharedHead...)
	return append(append(a[:4:4], "203.0.113.2/29", "", ""), a[5:]...)
}

func TestShared_RCLI65_SharedOnStaticWANSwitchesOnYes(t *testing.T) {
	a := append(staticHead(), "y", "shared", "y", "primary", "aa:bb:cc:dd:ee:03", "", "", "", "", "", "", "", "", "y", "")
	r := newRig(append(a, sharedTail...), nil)
	cfg, _ := r.gather(t, nil)
	if !strings.Contains(r.out.String(), "the WAN must be on DHCP") {
		t.Errorf("no plain statement:\n%s", r.out)
	}
	w := sub(cfg, "wan")
	if _, ok := w.Get("gateway"); get(t, w, "address") != "dhcp" || ok {
		t.Errorf("wan: %v", get(t, w, "address"))
	}
	if errs := validate.Validate(cfg); len(errs) != 0 {
		t.Errorf("validate: %v", errs)
	}
	if _, err := model.Resolve(cfg); err != nil {
		t.Errorf("resolve: %v", err)
	}
}

func TestShared_RCLI65_SharedOnStaticWANNoFallsBackToVIP(t *testing.T) {
	a := append(staticHead(), "y", "shared", "n", "primary", "aa:bb:cc:dd:ee:03", "", "", "", "203.0.113.3/29", "", "", "y", "")
	r := newRig(append(a, sharedTail...), nil)
	cfg, _ := r.gather(t, nil)
	if !strings.Contains(r.out.String(), "configuring the static-VIP shape instead") {
		t.Errorf("no message:\n%s", r.out)
	}
	ha := sub(cfg, "ha")
	if get(t, sub(cfg, "wan"), "address") != "203.0.113.2/29" || get(t, ha, "vip", "wan") != "203.0.113.3/29" {
		t.Errorf("ha:\n%s", flatOf(ha))
	}
	if _, ok := ha.Get("peer_lan"); ok {
		t.Error("peer_lan on a vip pair")
	}
}

func TestShared_RCLI65_BirdWANRefusesShared(t *testing.T) {
	a := append([]string(nil), sharedHead...)
	a = append(append(a[:3:3], "bird", "198.51.100.2/30", ""), a[5:]...)
	a = append(a, "y", "shared", "primary", "aa:bb:cc:dd:ee:03", "", "", "", "198.51.100.3/30", "", "", "y", "", "", "")
	a = append(a, sharedTail...)
	r := newRig(a, nil)
	cfg, _ := r.gather(t, nil)
	if !strings.Contains(r.out.String(), "not a bird WAN") {
		t.Errorf("no refusal:\n%s", r.out)
	}
	if _, ok := sub(cfg, "ha").Get("peer_lan"); ok {
		t.Error("peer_lan on a vip pair")
	}
}

func TestShared_RCLI37_RCLI65_StandaloneFileToSharedKeepsUnrelatedKeys(t *testing.T) {
	prev, err := config.Parse([]byte(`schema_version: 2
hostname: fw-a
wan: {match: {mac: "aa:bb:cc:dd:ee:01"}, name: wan0, mode: gateway, address: 203.0.113.2/29, gateway: 203.0.113.1, dns: [9.9.9.9]}
lan: {match: {mac: "aa:bb:cc:dd:ee:02"}, name: lan0, mode: flat, address: 10.10.0.1/24, domain: lan.example.net}
firewall: {lan_to_wan: allow, wan_to_local: [icmp], lan_to_local: [ssh, dhcp, dns, icmp], keep_fw: 1}
extra_top: 7
`))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(nil, nil)
	r.env.In = &shapeShared{out: r.out}
	cfg, _ := r.gather(t, prev.(*config.Map))
	if get(t, cfg, "extra_top") != int64(7) || get(t, sub(cfg, "firewall"), "keep_fw") != int64(1) || get(t, sub(cfg, "wan"), "address") != "dhcp" {
		t.Errorf("cfg lost keys or WAN not dhcp (%v)", get(t, sub(cfg, "wan"), "address"))
	}
	if get(t, sub(cfg, "ha"), "wan", "shared") != true {
		t.Error("not shared")
	}
}

// shapeShared answers the defaults, y to the pair, shared to the shape and y to the switch.
type shapeShared struct{ out *bytes.Buffer }

func (h *shapeShared) Read(p []byte) (int, error) {
	line := "\n"
	l := lastLine(h.out.String())
	switch {
	case strings.Contains(l, "configure an A/B failover pair"):
		line = "y\n"
	case strings.Contains(l, "HA MAC"):
		line = "aa:bb:cc:dd:ee:03\n"
	case strings.Contains(l, "pair shape"):
		line = "shared\n"
	case strings.Contains(l, "switch the WAN to DHCP"):
		line = "y\n"
	}
	return copy(p, line), nil
}
