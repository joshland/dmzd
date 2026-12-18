// SPDX-License-Identifier: GPL-2.0-only

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// splitDir makes a directory holding the example as node.yml and dmzd.yml and returns the path of dmzd.yml.
func splitDir(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(b)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, data := range map[string][]byte{config.NodeFile: node, config.MainFile: shared} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o640); err != nil {
			t.Fatal(err)
		}
	}
	return filepath.Join(dir, config.MainFile)
}

func fileText(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestEdit_RCFG59_LoadConfigIsTheMergedDocument: with node.yml beside dmzd.yml the editor reads both as one document.
func TestEdit_RCFG59_LoadConfigIsTheMergedDocument(t *testing.T) {
	cfg, err := LoadConfig(splitDir(t))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"hostname", "wan", "lan", "firewall"} {
		if _, ok := cfg.Get(k); !ok {
			t.Errorf("the merged document lacks %q", k)
		}
	}
}

// TestEdit_RCFG60_PlainEditNeverWritesTheNodeFile: an edit of a shared key rewrites dmzd.yml and leaves node.yml; an edit of a node key is refused and
// writes neither file.
func TestEdit_RCFG60_PlainEditNeverWritesTheNodeFile(t *testing.T) {
	tests := []struct {
		name       string
		mut        Mutation
		wantCode   int
		wantShared bool // dmzd.yml changes
		wantErr    string
	}{
		{"shared key", func(m *config.Map) (string, error) {
			fw, _ := m.Get("firewall")
			fw.(*config.Map).Set("lan_to_local", []any{"ssh", "dhcp", "dns"})
			return "firewall changed", nil
		}, 0, true, ""},
		{"node key", func(m *config.Map) (string, error) { m.Set("hostname", "fw-z"); return "hostname set", nil }, 1, false, config.NodeFile},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			path := splitDir(t)
			nodePath := filepath.Join(filepath.Dir(path), config.NodeFile)
			nodeBefore, sharedBefore := fileText(t, nodePath), fileText(t, path)
			c, _, errb, _ := testCtx()
			if code := runEdit(c, path, tc.mut, "--no-apply"); code != tc.wantCode {
				t.Fatalf("exit %d, want %d\n%s", code, tc.wantCode, errb)
			}
			if tc.wantErr != "" && !strings.Contains(errb.String(), tc.wantErr) {
				t.Errorf("stderr lacks %q:\n%s", tc.wantErr, errb)
			}
			if got := fileText(t, nodePath); got != nodeBefore {
				t.Errorf("node.yml changed:\n%s", got)
			}
			if changed := fileText(t, path) != sharedBefore; changed != tc.wantShared {
				t.Errorf("dmzd.yml changed = %v, want %v", changed, tc.wantShared)
			}
		})
	}
}

// TestApplyDocument_RCFG60_RefusesANodeChange: ApplyDocument writes through config.WriteFile without NodeWritable, so a document that changes a node key
// leaves both files as they were and the apply does not run.
func TestApplyDocument_RCFG60_RefusesANodeChange(t *testing.T) {
	path := splitDir(t)
	nodePath := filepath.Join(filepath.Dir(path), config.NodeFile)
	nodeBefore, sharedBefore := fileText(t, nodePath), fileText(t, path)
	merged, err := config.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(merged), "hostname: fw-a", "hostname: fw-z", 1)
	c, _, errb, run := testCtx()
	c.Env = func(k string) string {
		if k == "DMZ_CONFIG" {
			return path
		}
		return ""
	}
	if rc := ApplyDocument(c, []byte(doc), ApplyOpts{}); rc == 0 {
		t.Fatalf("a node change was applied:\n%s", errb)
	}
	if fileText(t, nodePath) != nodeBefore || fileText(t, path) != sharedBefore {
		t.Error("a file changed")
	}
	if len(run.Log) != 0 {
		t.Errorf("the apply ran: %v", run.Log)
	}
}

// TestApplyConfig_RCFG59_ValidatesTheMergedDocument: validate on a dmzd.yml with its node.yml beside reads the pair.
func TestApplyConfig_RCFG59_ValidatesTheMergedDocument(t *testing.T) {
	c, _, errb, _ := testCtx()
	if rc := ValidateFile(c, splitDir(t)); rc != 0 {
		t.Errorf("exit %d:\n%s", rc, errb)
	}
}

// TestValidate_RCFG59_PeerIsTheMergedDocumentToo: --peer reads the peer's node.yml beside its dmzd.yml, so a split pair compared with itself
// has no difference (report-160: the zones were in node.yml and looked absent on the peer).
func TestValidate_RCFG59_PeerIsTheMergedDocumentToo(t *testing.T) {
	path := splitDir(t)
	c, _, errb, _ := testCtx()
	if rc := validateFile(c, path, path); rc != 0 {
		t.Errorf("exit %d:\n%s", rc, errb)
	}
}

// TestApplyDocument_RCFG60_NodeWritableWritesBothFiles: a caller that may change the node (ha add, restore) gets node.yml and dmzd.yml both written.
func TestApplyDocument_RCFG60_NodeWritableWritesBothFiles(t *testing.T) {
	path := splitDir(t)
	nodePath := filepath.Join(filepath.Dir(path), config.NodeFile)
	merged, err := config.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	doc := strings.Replace(string(merged), "hostname: fw-a", "hostname: fw-z", 1)
	c, _, errb, _ := testCtx()
	c.Env = func(k string) string {
		if k == "DMZ_CONFIG" {
			return path
		}
		return ""
	}
	if rc := ApplyDocument(c, []byte(doc), ApplyOpts{Check: true, NodeWritable: true}); rc != 0 {
		t.Fatalf("exit %d:\n%s", rc, errb)
	}
	if !strings.Contains(fileText(t, nodePath), "fw-z") {
		t.Errorf("node.yml was not written:\n%s", fileText(t, nodePath))
	}
	if got, _ := config.ReadFile(path); string(got) != doc {
		t.Errorf("the merged document is not the one given:\n%s", got)
	}
}

// R-CFG-61: the first apply on a box that has only gateway.yml splits it (the hook is set by the migrate package); not with -c, not with --check.
func TestApply_RCFG61_TheFirstApplySplitsAOneFileBox(t *testing.T) {
	old := AutoSplit
	defer func() { AutoSplit = old }()
	for _, tc := range []struct {
		name      string
		args      []string
		withRoot  bool
		wantCalls int
	}{
		{"default path, only gateway.yml", []string{"apply"}, true, 1},
		{"--check changes nothing", []string{"apply", "--check"}, true, 0},
		{"an explicit -c file is applied as it is", []string{"-c", "{root}/etc/dmz/gateway.yml", "apply"}, true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			_ = os.MkdirAll(filepath.Join(root, "etc/dmz"), 0o755)
			_ = os.WriteFile(filepath.Join(root, "etc/dmz/gateway.yml"), []byte("schema_version: 2\n"), 0o640)
			calls := 0
			AutoSplit = func(*Ctx, string) error { calls++; return nil }
			c, _, _, _ := testCtx()
			c.Env = func(k string) string {
				if k == "DMZ_ROOT" {
					return root
				}
				return ""
			}
			args := make([]string, len(tc.args))
			for i, a := range tc.args {
				args[i] = strings.ReplaceAll(a, "{root}", root)
			}
			Execute(c, Root(c.Prog), args) // the apply itself fails on the stub document; only the hook is looked at
			if calls != tc.wantCalls {
				t.Errorf("AutoSplit called %d times, want %d", calls, tc.wantCalls)
			}
		})
	}
}

// R-CFG-58, R-APPLY-52: an apply of the configuration of a split box goes through the daemon (its rollback timer), as that of a one-file box.
func TestViaDaemon_RCFG58_TheDaemonServesTheMainFileOfTheSplitLayout(t *testing.T) {
	for _, tc := range []struct {
		path string
		want bool
	}{
		{"/etc/dmz/gateway.yml", true},
		{"/etc/dmz/dmzd.yml", true},
		{"/etc/dmz/node.yml", false},
		{"/tmp/other.yml", false},
		{"/etc/other/dmzd.yml", false},
	} {
		if got := daemonServes(tc.path); got != tc.want {
			t.Errorf("daemonServes(%s) = %v, want %v", tc.path, got, tc.want)
		}
	}
}
