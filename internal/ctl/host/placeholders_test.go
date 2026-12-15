// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const placeholderCfg = `hostname: fw
wan: {name: wan0, match: {name: ens18}, address: dhcp}
lan: {name: lan0, match: {name: %s}, address: 10.20.0.1/24}
`

// TestTakeover_QWEB13_BindsDeviceNamesFirst: a configuration made on a workstation names its NICs by device; the takeover binds each name to the NIC's
// MAC and writes the configuration back before anything else (no device name stays for OriginalName=, report-137); a name that is no NIC of this box
// refuses the takeover with the file unchanged.
func TestTakeover_QWEB13_BindsDeviceNamesFirst(t *testing.T) {
	for _, tc := range []struct {
		name, lan, want string
	}{
		{"both NICs present", "ens19", ""},
		{"a name that is no NIC", "eth9", `there is no NIC "eth9"`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			for _, n := range []struct{ name, mac string }{{"ens18", "52:54:00:00:00:18"}, {"ens19", "52:54:00:00:00:19"}} {
				dir := filepath.Join(e.root, "sys/class/net", n.name)
				if err := os.MkdirAll(filepath.Join(dir, "device"), 0o755); err != nil {
					t.Fatal(err)
				}
				_ = os.WriteFile(filepath.Join(dir, "address"), []byte(n.mac+"\n"), 0o644)
				_ = os.WriteFile(filepath.Join(dir, "operstate"), []byte("up\n"), 0o644)
			}
			path := filepath.Join(e.root, "etc/dmz/gateway.yml")
			if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
				t.Fatal(err)
			}
			cfgText := strings.Replace(placeholderCfg, "%s", tc.lan, 1)
			if err := os.WriteFile(path, []byte(cfgText), 0o644); err != nil {
				t.Fatal(err)
			}
			if tc.want != "" {
				if rc := e.ctl("takeover"); rc == 0 || !strings.Contains(e.err.String(), tc.want) || !strings.Contains(e.err.String(), "not started") {
					t.Errorf("rc %d, stderr %q", rc, e.err)
				}
				if b, _ := os.ReadFile(path); string(b) != cfgText {
					t.Errorf("the configuration changed:\n%s", b)
				}
				return
			}
			c := newCtx(e)
			cfg, err := loadForTest(path)
			if err != nil {
				t.Fatal(err)
			}
			if code, ok := bindPlaceholders(c, path, cfg); !ok {
				t.Fatalf("bind: %d %s", code, e.err)
			}
			b, _ := os.ReadFile(path)
			if !strings.Contains(string(b), "52:54:00:00:00:18") || !strings.Contains(string(b), "52:54:00:00:00:19") || strings.Contains(string(b), "ens1") {
				t.Errorf("the configuration is not bound by MAC:\n%s", b)
			}
			if !strings.Contains(e.out.String(), "bound wan0: ens18") {
				t.Errorf("stdout %q", e.out)
			}
		})
	}
}

func loadForTest(path string) (*config.Map, error) { return cli.LoadConfig(path) }
