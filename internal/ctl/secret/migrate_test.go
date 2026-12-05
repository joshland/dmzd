// SPDX-License-Identifier: GPL-2.0-only

package secret

import (
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

const oldCfg = `# my gateway
ha:
  enabled: true
  auth_pass_file: /etc/dmz/ha.secret   # keep this comment
  sync_key_file: "/etc/dmz/ha-sync.key"
wan:
  ipv6:
    tunnel:
      update: {tunnel_id: 1, username: u, password_file: '/etc/dmz/he.secret'}
admin:
  peer: {api_token_file: /etc/dmz/admin/peer.token}
routing:
  ospf:
    areas:
      - interfaces:
          - {name: lan0, auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf.lan0.key}}
          - {name: lan1, auth: {type: md5, key_id: 1, key_file: /etc/dmz/ospf.lan0.key}}
`

func oldFS() *apply.MemFS {
	m := apply.NewMemFS()
	m.Put("/etc/dmz/gateway.yml", oldCfg, 0o640)
	m.Put("/etc/dmz/ha.secret", "vrrp\n", 0o600)
	m.Put("/etc/dmz/ha-sync.key", "sync\n", 0o600)
	m.Put("/etc/dmz/he.secret", "he\n", 0o600)
	m.Put("/etc/dmz/admin/peer.token", "tok\n", 0o600)
	m.Put("/etc/dmz/ospf.lan0.key", "ospf\n", 0o640)
	_ = m.Chown("/etc/dmz/ospf.lan0.key", "root", "bird")
	return m
}

// TestMigrate_RSEC41_MovesAndRewrites: the flat files move into the per-kind directories (0700) keeping mode and owner, and only the paths change in the config.
func TestMigrate_RSEC41_MovesAndRewrites(t *testing.T) {
	m := oldFS()
	res, err := Migrate(m, "/etc/dmz/gateway.yml")
	if err != nil || len(res.Problems) != 0 {
		t.Fatalf("err %v problems %v", err, res.Problems)
	}
	for to, want := range map[string]string{
		"/etc/dmz/ha/vrrp.secret": "vrrp\n", "/etc/dmz/ha/sync.key": "sync\n", "/etc/dmz/he/update.secret": "he\n",
		"/etc/dmz/peer/api.token": "tok\n", "/etc/dmz/ospf/lan0.key": "ospf\n",
	} {
		if got, ok := m.Content(to); !ok || got != want {
			t.Errorf("%s: %q %v", to, got, ok)
		}
	}
	for _, old := range []string{"/etc/dmz/ha.secret", "/etc/dmz/ha-sync.key", "/etc/dmz/he.secret", "/etc/dmz/admin/peer.token", "/etc/dmz/ospf.lan0.key"} {
		if _, ok := m.Content(old); ok {
			t.Errorf("%s is still there", old)
		}
	}
	for d, mode := range map[string]uint32{"/etc/dmz/ha": 0o750, "/etc/dmz/he": 0o700, "/etc/dmz/peer": 0o700, "/etc/dmz/ospf": 0o700} { // R-SEC-41: /etc/dmz/ha 0750 (networkd reads wgha0.key)
		if st, err := m.Lstat(d); err != nil || !st.IsDir || st.Mode != mode {
			t.Errorf("%s: %+v %v", d, st, err)
		}
	}
	if st, _ := m.Lstat("/etc/dmz/ospf/lan0.key"); st.Mode != 0o640 || st.Group != "bird" {
		t.Errorf("mode and owner not kept: %+v", st)
	}
	if st, _ := m.Lstat("/etc/dmz/gateway.yml"); st.Mode != 0o640 {
		t.Errorf("config mode %o", st.Mode)
	}
	got, _ := m.Content("/etc/dmz/gateway.yml")
	want := strings.NewReplacer("/etc/dmz/ha.secret", "/etc/dmz/ha/vrrp.secret", "/etc/dmz/ha-sync.key", "/etc/dmz/ha/sync.key", "/etc/dmz/he.secret", "/etc/dmz/he/update.secret",
		"/etc/dmz/admin/peer.token", "/etc/dmz/peer/api.token", "/etc/dmz/ospf.lan0.key", "/etc/dmz/ospf/lan0.key").Replace(oldCfg)
	if got != want {
		t.Errorf("config:\n%s\nwant:\n%s", got, want)
	}
	if len(res.Moved) != 5 || len(res.Rewrote) != 6 {
		t.Errorf("moved %v rewrote %v", res.Moved, res.Rewrote)
	}
}

// TestMigrate_RSEC41_Idempotent: a second run changes nothing; an interrupted run (files moved, config not) finishes.
func TestMigrate_RSEC41_Idempotent(t *testing.T) {
	m := oldFS()
	if _, err := Migrate(m, "/etc/dmz/gateway.yml"); err != nil {
		t.Fatal(err)
	}
	before, _ := m.Content("/etc/dmz/gateway.yml")
	res, err := Migrate(m, "/etc/dmz/gateway.yml")
	if err != nil || res.Changed() || len(res.Problems) != 0 {
		t.Fatalf("second run: %v %+v", err, res)
	}
	if after, _ := m.Content("/etc/dmz/gateway.yml"); after != before {
		t.Error("the second run changed the config")
	}
	// the files moved, the config still names the old paths
	m2 := oldFS()
	for _, p := range [][2]string{{"/etc/dmz/ha.secret", "/etc/dmz/ha/vrrp.secret"}, {"/etc/dmz/ha-sync.key", "/etc/dmz/ha/sync.key"}} {
		_ = m2.Rename(p[0], p[1])
	}
	res, err = Migrate(m2, "/etc/dmz/gateway.yml")
	if err != nil || len(res.Problems) != 0 || len(res.Moved) != 3 || len(res.Rewrote) != 6 {
		t.Errorf("resume: %v %+v", err, res)
	}
}

// TestMigrate_RSEC41_Conflicts: both files present and different, a custom path, and a config that is already right are reported, never overwritten.
func TestMigrate_RSEC41_Conflicts(t *testing.T) {
	m := oldFS()
	m.Put("/etc/dmz/ha/vrrp.secret", "other\n", 0o600)
	m.Put("/etc/dmz/gateway.yml", strings.Replace(oldCfg, "/etc/dmz/ha-sync.key", "/root/sync.key", 1), 0o640)
	res, err := Migrate(m, "/etc/dmz/gateway.yml")
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Problems) != 2 {
		t.Fatalf("problems %v", res.Problems)
	}
	if got, _ := m.Content("/etc/dmz/ha.secret"); got != "vrrp\n" {
		t.Error("the conflicting old file was touched")
	}
	if got, _ := m.Content("/etc/dmz/ha/vrrp.secret"); got != "other\n" {
		t.Error("the file in place was replaced")
	}
	cfg, _ := m.Content("/etc/dmz/gateway.yml")
	if !strings.Contains(cfg, "auth_pass_file: /etc/dmz/ha.secret") || !strings.Contains(cfg, "/root/sync.key") || !strings.Contains(cfg, "/etc/dmz/he/update.secret") {
		t.Errorf("config:\n%s", cfg)
	}
	// identical content in both places: the old one goes
	m = oldFS()
	m.Put("/etc/dmz/ha/vrrp.secret", "vrrp\n", 0o600)
	if res, err := Migrate(m, "/etc/dmz/gateway.yml"); err != nil || len(res.Problems) != 0 {
		t.Fatalf("%v %+v", err, res)
	}
	if _, ok := m.Content("/etc/dmz/ha.secret"); ok {
		t.Error("the duplicate was kept")
	}
}

// TestMigrate_RSEC41_NoConfigNothingToDo: no gateway.yml (a fresh install) is not an error.
func TestMigrate_RSEC41_NoConfigNothingToDo(t *testing.T) {
	res, err := Migrate(apply.NewMemFS(), "/etc/dmz/gateway.yml")
	if err != nil || res.Changed() || len(res.Problems) != 0 {
		t.Errorf("%v %+v", err, res)
	}
}

// TestMigrate_RCFG58_SplitLayoutMigratesBothFiles: with node.yml beside dmzd.yml both are migrated, each in place: ha.auth_pass_file is in node.yml.
func TestMigrate_RCFG58_SplitLayoutMigratesBothFiles(t *testing.T) {
	fsys := apply.NewMemFS()
	_ = fsys.MkdirAll("/etc/dmz")
	put := func(p, c string) {
		if err := fsys.WriteFile(p, []byte(c), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	put("/etc/dmz/node.yml", "ha:\n  auth_pass_file: /etc/dmz/ha.secret\n")
	put("/etc/dmz/dmzd.yml", "hostname: fw-a\n")
	put("/etc/dmz/ha.secret", "x\n")
	res, err := Migrate(fsys, "/etc/dmz/dmzd.yml")
	if err != nil {
		t.Fatal(err)
	}
	node, _ := fsys.ReadFile("/etc/dmz/node.yml")
	if !res.Changed() || strings.Contains(string(node), "/etc/dmz/ha.secret") || !strings.Contains(string(node), "/etc/dmz/ha/") {
		t.Errorf("node.yml was not migrated: %+v\n%s", res, node)
	}
}
