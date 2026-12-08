// SPDX-License-Identifier: GPL-2.0-only

package secret

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// sealRun runs `dmzctl secret ARGS` with DMZ_ROOT=root and the shared-wan HA example as the configuration.
func sealRun(t *testing.T, root, cfg string, args ...string) (int, string) {
	t.Helper()
	var out, errb bytes.Buffer
	vars := map[string]string{"DMZ_ROOT": root, "DMZ_CONFIG": cfg}
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] }}
	rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{Spec()}}, append([]string{"secret"}, args...))
	return rc, errb.String()
}

// R-HA-53: while this node is sealed, secret set and generate refuse on the pair's files (ha.auth_pass_file, ha.sync_key_file) and name `ha seal off`;
// they stay allowed on any other file, and on the pair's files once the seal is off.
func TestSeal_RHA53_SecretRefusesThePairsFilesWhileSealed(t *testing.T) {
	b, err := os.ReadFile("../../../reference/examples/gateway-ha-shared-wan.yml")
	if err != nil {
		t.Fatal(err)
	}
	// the example's secret files are /etc/dmz/ha/vrrp.secret and /etc/dmz/ha/sync.key; below DMZ_ROOT they are root/etc/dmz/ha/...
	for _, tc := range []struct {
		name, file string
		cmd        []string
		refused    bool
	}{
		{"generate auth_pass_file", "etc/dmz/ha/vrrp.secret", []string{"generate"}, true},
		{"generate sync_key_file", "etc/dmz/ha/sync.key", []string{"generate"}, true},
		{"set auth_pass_file", "etc/dmz/ha/vrrp.secret", []string{"set"}, true},
		{"set sync_key_file with --force", "etc/dmz/ha/sync.key", []string{"set", "--force"}, true},
		{"generate force sync_key_file", "etc/dmz/ha/sync.key", []string{"generate", "--force"}, true},
		{"generate another file", "etc/dmz/other.secret", []string{"generate"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			cfg := filepath.Join(root, "gateway.yml")
			if err := os.WriteFile(cfg, b, 0o644); err != nil {
				t.Fatal(err)
			}
			seal := filepath.Join(root, "var/lib/dmz/ha/seal.json")
			if err := os.MkdirAll(filepath.Dir(seal), 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(seal, []byte(`{"sealed":true}`), 0o600); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(root, tc.file)
			args := append(append([]string{}, tc.cmd...), path)
			rc, errs := sealRun(t, root, cfg, args...)
			if tc.refused {
				if rc == 0 || !strings.Contains(errs, "dmzctl ha seal off") {
					t.Fatalf("rc %d %q", rc, errs)
				}
				if _, err := os.Stat(path); err == nil {
					t.Error("the file was written while sealed")
				}
				if err := os.WriteFile(seal, []byte(`{"sealed":false}`), 0o600); err != nil {
					t.Fatal(err)
				}
				if tc.cmd[0] == "generate" {
					if rc, errs := sealRun(t, root, cfg, args...); rc != 0 {
						t.Errorf("after seal off rc %d %q", rc, errs)
					}
				}
				return
			}
			if rc != 0 {
				t.Errorf("an unrelated file while sealed: rc %d %q", rc, errs)
			}
		})
	}
}
