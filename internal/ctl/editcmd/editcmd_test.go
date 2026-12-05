// SPDX-License-Identifier: GPL-2.0-only

package editcmd

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func splitDir(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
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
	return dir
}

func run(t *testing.T, env map[string]string, args ...string) (int, string, string) {
	t.Helper()
	var out, errb bytes.Buffer
	c := cli.NewCtx("dmzctl")
	c.Stdout, c.Stderr = &out, &errb
	c.Env = func(k string) string { return env[k] }
	root := &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String}}, Subs: []*cli.Spec{Spec()}}
	code := cli.Execute(c, root, args)
	return code, out.String(), errb.String()
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestEditNode_RCFG60_WritesTheNodeFileOnly: `edit node FILE` replaces node.yml (the old one kept as node.yml.bak) with the merged result valid, leaves the
// shared keys of dmzd.yml as they were, and refuses a file that would make the merged document invalid or that holds a shared key.
func TestEditNode_RCFG60_WritesTheNodeFileOnly(t *testing.T) {
	tests := []struct {
		name    string
		edit    func(node string) string
		want    int
		wantErr string
		changed bool
	}{
		{"hostname", func(n string) string { return strings.Replace(n, "hostname: fw-a", "hostname: fw-z", 1) }, 0, "", true},
		{"a shared key in node.yml", func(n string) string { return n + "firewall: {lan_to_wan: allow}\n" }, 1, "belongs in dmzd.yml", false},
		{"invalid merged document", func(n string) string { return strings.Replace(n, "mode: gateway", "mode: bogus", 1) }, 1, "invalid", false},
		{"no change", func(n string) string { return n }, 0, "", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := splitDir(t)
			np, mp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
			nodeBefore, sharedBefore := read(t, np), read(t, mp)
			f := filepath.Join(t.TempDir(), "new-node.yml")
			if err := os.WriteFile(f, []byte(tc.edit(nodeBefore)), 0o600); err != nil {
				t.Fatal(err)
			}
			code, _, errs := run(t, nil, "-c", mp, "edit", "node", "--no-apply", f)
			if code != tc.want || (tc.wantErr != "" && !strings.Contains(errs, tc.wantErr)) {
				t.Fatalf("exit %d (want %d):\n%s", code, tc.want, errs)
			}
			if got := read(t, np) != nodeBefore; got != tc.changed {
				t.Errorf("node.yml changed = %v, want %v", got, tc.changed)
			}
			if tc.changed {
				if read(t, np+".bak") != nodeBefore {
					t.Error("node.yml.bak is not the previous node.yml")
				}
				if !strings.Contains(read(t, np), "fw-z") {
					t.Error("node.yml lacks the new hostname")
				}
			}
			if cfg, err := config.ReadFile(mp); err != nil || (tc.changed && !strings.Contains(string(cfg), "fw-z")) {
				t.Errorf("merged read: %v", err)
			}
			if tc.want == 0 && read(t, mp) != sharedBefore && !tc.changed {
				t.Error("dmzd.yml changed without a change")
			}
		})
	}
}

// TestEditNode_RCFG60_LegacyLayoutRefuses: a box with only gateway.yml has no node part.
func TestEditNode_RCFG60_LegacyLayoutRefuses(t *testing.T) {
	p := filepath.Join(t.TempDir(), "gateway.yml")
	if err := os.WriteFile(p, []byte("hostname: fw-a\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	if code, _, errs := run(t, nil, "-c", p, "edit", "node", "--no-apply"); code != 1 || !strings.Contains(errs, "dmzctl upgrade") {
		t.Errorf("exit %d:\n%s", code, errs)
	}
}

// TestEditNode_RCFG60_Editor: without FILE the editor named by $EDITOR changes a copy and the result is written.
func TestEditNode_RCFG60_Editor(t *testing.T) {
	dir := splitDir(t)
	np, mp := filepath.Join(dir, config.NodeFile), filepath.Join(dir, config.MainFile)
	code, _, errs := run(t, map[string]string{"EDITOR": "sed -i s/fw-a/fw-e/"}, "-c", mp, "edit", "node", "--no-apply")
	if code != 0 || !strings.Contains(read(t, np), "fw-e") {
		t.Fatalf("exit %d:\n%s\n%s", code, errs, read(t, np))
	}
}
