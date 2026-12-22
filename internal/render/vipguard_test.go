// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func vipModel(t *testing.T, key string) *model.Model {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", "gateway-ha-vpn.yml"))
	if err != nil {
		t.Fatal(err)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	if m.Ha.Shared != nil {
		t.Fatal("not a VIP pair")
	}
	m.Ha.SyncKeyFile = key
	return m
}

// R-HA-33, Q-HA-18: a VIP pair that names ha.sync_key_file runs the guard: the unit and its settings are rendered, keepalived tracks the guard's hold file
// (held at boot until the guard releases it) and starts after the guard.
func TestVipGuard_RHA33_UnitAndHoldTrackFile(t *testing.T) {
	p := Render(vipModel(t, "/etc/dmz/ha/sync.key"))
	unit, ok := fileText(p, "/etc/systemd/system/dmz-ha-guard.service")
	if !ok || !strings.Contains(unit, "Before=keepalived.service") || !strings.Contains(unit, "ExecStart=/usr/bin/dmz-ha-guard") || strings.Contains(unit, "shared WAN") {
		t.Errorf("guard unit: %v\n%s", ok, unit)
	}
	set, ok := fileText(p, "/etc/dmz/ha-guard.json")
	if !ok || !strings.Contains(set, `"sync_key_file": "/etc/dmz/ha/sync.key"`) || !strings.Contains(set, `"peer_lan": null`) || strings.Contains(set, "takeback") {
		t.Errorf("guard settings: %v\n%s", ok, set)
	}
	ka, _ := fileText(p, "/etc/keepalived/keepalived.conf")
	for _, want := range []string{"track_file dmz_hold {", `file "/run/dmz/ha.hold"`, "init_file 1", "        dmz_maint\n        dmz_held\n        dmz_hold\n"} {
		if !strings.Contains(ka, want) {
			t.Errorf("keepalived.conf lacks %q:\n%s", want, ka)
		}
	}
	dr, _ := fileText(p, "/etc/systemd/system/keepalived.service.d/dmz-ha.conf")
	if !strings.Contains(dr, "After=conntrackd.service dmz-ha-guard.service") || !strings.Contains(dr, "Wants=conntrackd.service dmz-ha-guard.service") {
		t.Errorf("keepalived starts after the guard:\n%s", dr)
	}
	svc := false
	for _, s := range p.Services {
		svc = svc || (s.Name == "dmz-ha-guard.service" && s.Enabled)
	}
	if !svc {
		t.Error("the guard service is not enabled in the plan")
	}
	if !slices.Contains(p.OwnedGlobs, "/etc/systemd/system/dmz-ha-guard.service") || !slices.Contains(p.OwnedGlobs, "/etc/dmz/ha-guard.json") {
		t.Errorf("the guard's files are not owned: %v", p.OwnedGlobs)
	}
}

// Without ha.sync_key_file the guard cannot run, so nothing waits for it: no hold file, no unit (a held node with no guard would stay in FAULT).
func TestVipGuard_RHA33_NoKeyNoGuard(t *testing.T) {
	p := Render(vipModel(t, ""))
	if _, ok := fileText(p, "/etc/systemd/system/dmz-ha-guard.service"); ok {
		t.Error("a guard unit without a sync key")
	}
	ka, _ := fileText(p, "/etc/keepalived/keepalived.conf")
	if strings.Contains(ka, "dmz_hold") {
		t.Error("keepalived tracks a hold file nothing writes")
	}
}
