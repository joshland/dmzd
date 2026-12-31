// SPDX-License-Identifier: GPL-2.0-only

package migrate

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// boxCtx is a context whose configuration is dir/dmzd.yml (or dir/gateway.yml before the split) and whose $DMZ_ROOT is root.
func boxCtx(t *testing.T, cfg string) (*cli.Ctx, *bytes.Buffer, *bytes.Buffer, string) {
	t.Helper()
	root := t.TempDir()
	out, errb := &bytes.Buffer{}, &bytes.Buffer{}
	return &cli.Ctx{Prog: "dmzctl", Stdout: out, Stderr: errb, Stdin: strings.NewReader(""), Ctx: context.Background(),
		Env: func(k string) string {
			switch k {
			case "DMZ_ROOT":
				return root
			case "DMZ_CONFIG":
				return cfg
			}
			return ""
		}, Now: func() time.Time { return time.Date(2026, 12, 30, 12, 0, 0, 0, time.UTC) }}, out, errb, root
}

const s3Node = "# fw1: the admin's note\nschema_version: 2\nhostname: fw1\nwan:\n  match: {mac: \"aa:bb:cc:dd:ee:01\"}\n  name: wan0\n  address: 203.0.113.3/29\n  gateway: 203.0.113.1\n" +
	"lan:\n  match: {mac: \"aa:bb:cc:dd:ee:02\"}\n  name: lan0\n  address: 10.20.0.3/24\n  domain: lan.example.net\n  remote_networks: [10.30.0.0/16]\n" +
	"ha:\n  enabled: true\n  role: secondary\n  interface: {match: {mac: \"aa:bb:cc:dd:ee:03\"}, name: ha0, address: 192.168.255.2/30}\n  peer: 192.168.255.1\n" +
	"  vip: {lan: 10.20.0.1/24, wan: 203.0.113.4/29}\n  vrid: 10\n  auth_pass_file: /etc/dmz/ha/vrrp.secret\n  sync_key_file: /etc/dmz/ha/sync.key\n"

const s3Main = "# the pair's policy\nschema_version: 2\nfirewall:\n  lan_to_wan: allow\nzones:\n  lan0:\n    dhcp: {range: 10.20.0.100 - 10.20.0.199}\n"

func merged(t *testing.T, dir string) string {
	t.Helper()
	b, err := config.ReadFile(filepath.Join(dir, config.MainFile))
	if err != nil {
		t.Fatal(err)
	}
	v, err := config.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	m := v.(*config.Map)
	m.Delete("schema_version")
	return config.Canonical(m)
}

// TestUpgradeBox_RMIG28_TheStepsInOrder (Q-CFG-19): `dmzctl migrate upgrade` without FILE lists the box's pending steps (--check, exit 1), runs the
// automatic ones in order (a one-file box: split, then schema 3; a split box: the keys move and both files say 3), keeps the configuration the same
// and each file's opening comment, keeps the old files, logs each step, stops at a manual step (a links: in dmzd.yml) without changing anything,
// refuses a newer schema, and says nothing is left on a box at schema 3. --auto never fails.
func TestUpgradeBox_RMIG28_TheStepsInOrder(t *testing.T) {
	t.Run("a split box at schema 2 with the pair's keys in node.yml", func(t *testing.T) {
		dir := t.TempDir()
		mp := filepath.Join(dir, "dmzd.yml")
		_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(s3Node), 0o640)
		_ = os.WriteFile(mp, []byte(s3Main), 0o640)
		before := merged(t, dir)
		c, out, errb, root := boxCtx(t, mp)
		if code := cli.Execute(c, upgradeSpec(), []string{"--check"}); code != 1 || !strings.Contains(out.String(), "pending  schema-3") {
			t.Fatalf("--check: %d\n%s%s", code, out, errb)
		}
		if b, _ := os.ReadFile(mp); string(b) != s3Main {
			t.Fatal("--check changed dmzd.yml")
		}
		out.Reset()
		if code := cli.Execute(c, upgradeSpec(), nil); code != 0 {
			t.Fatalf("upgrade: %d\n%s%s", code, out, errb)
		}
		nb, _ := os.ReadFile(filepath.Join(dir, "node.yml"))
		mb, _ := os.ReadFile(mp)
		for _, w := range []string{"vip", "vrid", "remote_networks", "domain"} {
			if strings.Contains(string(nb), w) {
				t.Errorf("node.yml still has %s:\n%s", w, nb)
			}
		}
		if !strings.HasPrefix(string(nb), "# fw1: the admin's note\nschema_version: 3\n") || !strings.HasPrefix(string(mb), "# the pair's policy\nschema_version: 3\n") {
			t.Errorf("both files say 3 below their comment:\n%s\n---\n%s", nb, mb)
		}
		if !strings.Contains(string(mb), "ha_shared:") || !strings.Contains(string(mb), "remote_networks: [10.30.0.0/16]") {
			t.Errorf("dmzd.yml:\n%s", mb)
		}
		if merged(t, dir) != before {
			t.Error("the configuration changed")
		}
		if baks, _ := filepath.Glob(filepath.Join(dir, "*.bak-20261230")); len(baks) != 2 {
			t.Errorf("both old files kept: %v", baks)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, "node.yml.bak-20261230")); string(b) != s3Node {
			t.Error("the backup is the original node.yml")
		}
		if log, _ := os.ReadFile(filepath.Join(root, MigrationLog)); !strings.Contains(string(log), "schema-3 R-CFG-68") {
			t.Errorf("the step is logged: %q", log)
		}
		out.Reset()
		if code := cli.Execute(c, upgradeSpec(), []string{"--check"}); code != 0 || !strings.Contains(out.String(), "nothing to upgrade") {
			t.Errorf("a second check: %d %s", code, out)
		}
	})
	t.Run("a one-file box at schema 1: split, then schema 3", func(t *testing.T) {
		dir := t.TempDir()
		lp := filepath.Join(dir, "gateway.yml")
		_ = os.WriteFile(lp, []byte(v1Doc+"firewall:\n  lan_to_wan: allow\n"), 0o640)
		c, out, errb, _ := boxCtx(t, lp)
		if code := cli.Execute(c, upgradeSpec(), []string{"--check"}); code != 1 || !strings.Contains(out.String(), "pending  split") || !strings.Contains(out.String(), "pending  schema-3") {
			t.Fatalf("--check: %d\n%s%s", code, out, errb)
		}
		if code := cli.Execute(c, upgradeSpec(), nil); code != 0 {
			t.Fatalf("upgrade: %d\n%s%s", code, out, errb)
		}
		for _, f := range []string{"node.yml", "dmzd.yml"} {
			if b, _ := os.ReadFile(filepath.Join(dir, f)); !strings.Contains(string(b), "schema_version: 3\n") {
				t.Errorf("%s:\n%s", f, b)
			}
		}
		if _, err := os.Stat(lp); err == nil {
			t.Error("gateway.yml is gone (kept as .bak)")
		}
	})
	t.Run("a links: in dmzd.yml stops the run: manual", func(t *testing.T) {
		dir := t.TempDir()
		mp := filepath.Join(dir, "dmzd.yml")
		main := s3Main + "links:\n  - {name: lan0, kind: ethernet, match: {name: ens9}}\n"
		_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(s3Node), 0o640)
		_ = os.WriteFile(mp, []byte(main), 0o640)
		c, out, errb, _ := boxCtx(t, mp)
		if code := cli.Execute(c, upgradeSpec(), nil); code != 1 || !strings.Contains(errb.String(), "run: dmzctl links legacy") {
			t.Fatalf("upgrade: %d\n%s%s", code, out, errb)
		}
		if b, _ := os.ReadFile(mp); string(b) != main {
			t.Error("a manual step changes nothing")
		}
		errb.Reset()
		if code := cli.Execute(c, upgradeSpec(), []string{"--auto"}); code != 0 || !strings.Contains(errb.String(), "dmzctl links legacy") {
			t.Errorf("--auto: %d %s", code, errb)
		}
	})
	t.Run("a newer schema is refused", func(t *testing.T) {
		dir := t.TempDir()
		mp := filepath.Join(dir, "dmzd.yml")
		_ = os.WriteFile(filepath.Join(dir, "node.yml"), []byte(strings.Replace(s3Node, "schema_version: 2", "schema_version: 4", 1)), 0o640)
		_ = os.WriteFile(mp, []byte(strings.Replace(s3Main, "schema_version: 2", "schema_version: 4", 1)), 0o640)
		c, out, errb, _ := boxCtx(t, mp)
		if code := cli.Execute(c, upgradeSpec(), nil); code == 0 || !strings.Contains(errb.String(), "the schema of a newer dmzd") {
			t.Errorf("upgrade: %d\n%s%s", code, out, errb)
		}
		if code := cli.Execute(c, upgradeSpec(), []string{"--auto"}); code != 0 {
			t.Errorf("--auto never fails: %d", code)
		}
	})
}
