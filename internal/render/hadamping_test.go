// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/damp"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-HA-25 rule 5, R-HA-30: the guard's settings file carries ha.damping with the values in force, so that a change of a damping key changes the file and the
// apply reloads the guard (R-SW-22); a pair that sets nothing renders the file it did (no `damping` key).
func TestHADamping_RHA25_SettingsFileCarriesTheKeys(t *testing.T) {
	m := vipModel(t, "/etc/dmz/ha/sync.key")
	plain, _ := fileText(Render(m), "/etc/dmz/ha-guard.json")
	if strings.Contains(plain, "damping") {
		t.Fatalf("no ha.damping, but the file has the key:\n%s", plain)
	}
	h := damp.Defaults(damp.ClassHALink)
	h.HalfLife, h.MaxSuppress = 30*time.Second, 120*time.Second
	m.Ha.Damping = &model.HaDamping{Classes: map[damp.Class]damp.Params{damp.ClassHeartbeat: damp.Defaults(damp.ClassHeartbeat), damp.ClassHALink: h,
		damp.ClassOverlay: damp.Defaults(damp.ClassOverlay), damp.ClassWAN: damp.Defaults(damp.ClassWAN)}, Limiter: damp.LimiterParams{N: 2, Window: 2 * time.Minute, Cooldown: time.Hour}}
	set, _ := fileText(Render(m), "/etc/dmz/ha-guard.json")
	for _, want := range []string{`"damping": {`, `"ha_link": {`, `"half_life": 30`, `"max_suppress": 120`, `"role_limit": {`, `"changes": 2`, `"window": 120`, `"cooldown": 3600`, `"penalty": "1000"`} {
		if !strings.Contains(set, want) {
			t.Errorf("settings lack %q:\n%s", want, set)
		}
	}
	h.HalfLife = 31 * time.Second
	m.Ha.Damping.Classes[damp.ClassHALink] = h
	if again, _ := fileText(Render(m), "/etc/dmz/ha-guard.json"); again == set {
		t.Error("a changed half-life leaves the settings file as it was: the guard would not be reloaded")
	}
}
