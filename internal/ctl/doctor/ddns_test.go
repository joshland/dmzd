// SPDX-License-Identifier: GPL-2.0-only

package doctor

import (
	"os"
	"path/filepath"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// TestDoctor_RDNS30_DDNSLine: a warning (AL-DDNS-1) per failing name, an ok line when none failed, when it is off and on an HA standby; nothing without names.
func TestDoctor_RDNS30_DDNSLine(t *testing.T) {
	root := t.TempDir()
	os.MkdirAll(filepath.Join(root, "var/lib/dmz"), 0o755)
	os.WriteFile(filepath.Join(root, "var/lib/dmz/ddns.json"), []byte(`{"home.example.com": {"ip": "198.51.100.7", "ok": false, "result": "HTTP 403"}}`), 0o644)
	names := []model.DDNS{{Provider: "route53", Name: "home.example.com"}, {Provider: "route53", Name: "vpn.example.com"}}
	for _, tc := range []struct {
		name  string
		m     *model.Model
		level Level
		alert string
	}{
		{"failing", &model.Model{Wan: &model.Wan{Name: "wan0"}, DDNS: names}, Warn, "AL-DDNS-1"},
		{"off", &model.Model{Wan: &model.Wan{Name: "wan0"}, DDNS: names, DDNSOff: true}, OK, ""},
		{"HA standby", &model.Model{Wan: &model.Wan{Name: "wan0"}, DDNS: names, Ha: &model.Ha{}}, OK, ""},
		{"none failed", &model.Model{Wan: &model.Wan{Name: "wan0"}, DDNS: names[1:]}, OK, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fs := checkDDNS(root, tc.m)
			if len(fs) != 1 || fs[0].Level != tc.level || fs[0].Alert != tc.alert || fs[0].Check != "ddns" {
				t.Errorf("%+v", fs)
			}
		})
	}
	if fs := checkDDNS(root, &model.Model{Wan: &model.Wan{Name: "wan0"}}); len(fs) != 0 {
		t.Errorf("no names: %+v", fs)
	}
}
