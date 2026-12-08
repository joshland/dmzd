// SPDX-License-Identifier: GPL-2.0-only

package diagram

import (
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

var update = flag.Bool("update", false, "rewrite the golden files in testdata")

var (
	idRE     = regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_-]*$`)
	base64RE = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)
)

// load reads, validates and resolves a config the way dmzctl does (the validator's lines are a test failure here).
func load(t *testing.T, path string) *model.Model {
	t.Helper()
	b, err := testutil.ReadExample(path)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("%s: invalid: %s", path, strings.Join(errs, "; "))
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return m
}

// allConfigs lists every example of the repository, the reference examples and the v2 fixtures of this package.
func allConfigs(t *testing.T) []string {
	t.Helper()
	var out []string
	for _, root := range []string{"../../examples", "../../reference/examples", "testdata"} {
		err := filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
			if err != nil {
				return err
			}
			if !info.IsDir() && strings.HasSuffix(p, ".yml") && !strings.HasPrefix(filepath.Base(p), "dmzd") && !strings.HasSuffix(p, "-idea.yml") { // a dmzd.yml is half of a node file (R-CFG-58); a *-idea.yml is a design sketch, not a valid config (Q-HA-49)
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(out) < 10 {
		t.Fatalf("only %d configs found", len(out))
	}
	return out
}

// structureErrors checks the Archify schema rules that the Go types do not enforce: ids, enums, references, the grid.
func structureErrors(a *Architecture) []string {
	var errs []string
	bad := func(format string, args ...any) { errs = append(errs, fmt.Sprintf(format, args...)) }
	if a.SchemaVersion != 1 || a.DiagramType != "architecture" {
		bad("schema_version %d / diagram_type %q", a.SchemaVersion, a.DiagramType)
	}
	if a.Layout.Mode != "grid" || a.Layout.Cols < 1 || a.Layout.Cols > 12 {
		bad("layout %+v", a.Layout)
	}
	ids := map[string]bool{}
	cells := map[[2]int]string{}
	for _, c := range a.Components {
		if !idRE.MatchString(c.ID) {
			bad("component id %q is not valid", c.ID)
		}
		if ids[c.ID] {
			bad("component id %q is not unique", c.ID)
		}
		ids[c.ID] = true
		if !contains(Types, c.Type) {
			bad("component %s: type %q", c.ID, c.Type)
		}
		if c.Label == "" {
			bad("component %s: no label", c.ID)
		}
		if c.Row < 0 || c.Col < 0 || c.Col >= a.Layout.Cols {
			bad("component %s: cell %d,%d outside the grid (%d cols)", c.ID, c.Row, c.Col, a.Layout.Cols)
		}
		cell := [2]int{c.Row, c.Col}
		if other, taken := cells[cell]; taken {
			bad("components %s and %s share the cell %d,%d", other, c.ID, c.Row, c.Col)
		}
		cells[cell] = c.ID
	}
	for _, b := range a.Boundaries {
		if b.Kind != KindRegion && b.Kind != KindSecurityGroup {
			bad("boundary %q: kind %q", b.Label, b.Kind)
		}
		if len(b.Wraps) == 0 {
			bad("boundary %q wraps nothing", b.Label)
		}
		for _, w := range b.Wraps {
			if !ids[w] {
				bad("boundary %q wraps unknown id %q", b.Label, w)
			}
		}
	}
	connIDs := map[string]bool{}
	for _, c := range a.Connections {
		if !idRE.MatchString(c.ID) || connIDs[c.ID] {
			bad("connection id %q", c.ID)
		}
		connIDs[c.ID] = true
		if !ids[c.From] || !ids[c.To] {
			bad("connection %s: endpoint %q or %q does not exist", c.ID, c.From, c.To)
		}
		if !contains(Variants, c.Variant) {
			bad("connection %s: variant %q", c.ID, c.Variant)
		}
	}
	for _, c := range a.Cards {
		if !contains(Dots, c.Dot) || c.Title == "" || len(c.Items) == 0 {
			bad("card %q: dot %q or items", c.Title, c.Dot)
		}
	}
	if a.Meta.Title == "" || !strings.HasSuffix(a.Meta.Output, ".architecture.html") || a.Meta.Animation != "trace" {
		bad("meta %+v", a.Meta)
	}
	return errs
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestDiagram_RAI6_Structure(t *testing.T) {
	for _, path := range allConfigs(t) {
		t.Run(path, func(t *testing.T) {
			a := FromModel(load(t, path))
			for _, e := range structureErrors(a) {
				t.Error(e)
			}
		})
	}
}

func TestDiagram_RAI6_Deterministic(t *testing.T) {
	for _, path := range allConfigs(t) {
		t.Run(path, func(t *testing.T) {
			first, err := Marshal(FromModel(load(t, path)))
			if err != nil {
				t.Fatal(err)
			}
			second, err := Marshal(FromModel(load(t, path)))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first, second) {
				t.Fatal("two runs differ")
			}
			if !bytes.HasSuffix(first, []byte("}\n")) || bytes.HasSuffix(first, []byte("}\n\n")) {
				t.Errorf("output does not end with one newline after the object")
			}
		})
	}
}

// TestDiagram_RAI6_Golden holds the diagrams of the two reference topologies (testdata/*.architecture.json).
func TestDiagram_RAI6_Golden(t *testing.T) {
	cases := []struct{ name, config, golden string }{
		{"standalone", "../../examples/standalone/node.yml", "standalone.architecture.json"},
		{"vip-ha node-a", "../../examples/vip-ha/node-a.yml", "vip-ha-node-a.architecture.json"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := Marshal(FromModel(load(t, tc.config)))
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join("testdata", tc.golden)
			if *update {
				if err := os.WriteFile(path, got, 0o644); err != nil {
					t.Fatal(err)
				}
				return
			}
			want, err := os.ReadFile(path)
			if err != nil {
				t.Fatalf("%v (run with -update to create it)", err)
			}
			if !bytes.Equal(got, want) {
				gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
				for i := 0; i < len(gl) || i < len(wl); i++ {
					var g, w string
					if i < len(gl) {
						g = gl[i]
					}
					if i < len(wl) {
						w = wl[i]
					}
					if g != w {
						t.Fatalf("%s line %d differs:\n got: %s\nwant: %s", path, i+1, g, w)
					}
				}
			}
		})
	}
}

// TestDiagram_RAI6_NoSecret: the secret files of an HA example are named, never read, and their paths and any key-looking
// value stay out of the diagram.
func TestDiagram_RAI6_NoSecret(t *testing.T) {
	cases := []struct {
		name, config string
		forbidden    []string // strings that must not appear in the output
		secretKeys   bool     // the model must hold a secret path (sanity of the fixture)
	}{
		{name: "vip-ha with he and ha secret files", config: "../../examples/vip-ha/node-a-he.yml", secretKeys: true,
			forbidden: []string{"/etc/dmz/he/update.secret", "/etc/dmz/ha/vrrp.secret", "_file", ".secret", "password", "secret", "token", "heuser"}},
		{name: "fixture with a wireguard peer public key", config: "testdata/v2-routes-vpn.yml",
			forbidden: []string{"K9gGyX8OAK8aH8Myj6djqSaXI8jbj6xPk69x2xhtbpA=", "public_key", "/etc/dmz/ospf/v20.key", "/etc/dmz/he/update.secret", "_file", "password"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := load(t, tc.config)
			if tc.secretKeys && (m.Ha == nil || m.Ha.SecretFile == "") {
				t.Fatal("the fixture names no HA secret file")
			}
			out, err := Marshal(FromModel(m))
			if err != nil {
				t.Fatal(err)
			}
			text := string(out)
			for _, s := range tc.forbidden {
				if strings.Contains(text, s) {
					t.Errorf("output contains %q", s)
				}
			}
			if k := base64RE.FindString(text); k != "" {
				t.Errorf("output contains a key-looking value %q", k)
			}
			var generic any
			if err := json.Unmarshal(out, &generic); err != nil {
				t.Fatalf("output is not JSON: %v", err)
			}
		})
	}
}

// TestDiagram_RAI6_IDs: ids are valid and unique, a collision gets a numeric suffix, odd names are sanitised.
func TestDiagram_RAI6_IDs(t *testing.T) {
	cases := []struct{ in, want string }{
		{"lan0", "lan0"},
		{"1st", "n1st"},
		{"guest.net", "guest-net"},
		{"a b/c", "a-b-c"},
		{"", "n"},
	}
	for _, tc := range cases {
		if got := ident(tc.in); got != tc.want {
			t.Errorf("ident(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
	b := &builder{ids: map[string]bool{}}
	var got []string
	for _, in := range []string{"x", "x", "X", "x.", "fw-a"} {
		got = append(got, b.id(in))
	}
	want := []string{"x", "x-2", "X", "x-", "fw-a"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("ids %v, want %v", got, want)
	}
}

// TestDiagram_RAI6_Placement: a row wider than the grid wraps, and the grid stays inside 1..12 columns.
func TestDiagram_RAI6_Placement(t *testing.T) {
	cases := []struct {
		name     string
		perRow   []int // nodes per logical row
		wantCols int
		wantRows int
	}{
		{"one node", []int{1}, 1, 1},
		{"two rows", []int{2, 3}, 3, 2},
		{"a wide row wraps at 12", []int{14}, 12, 2},
		{"wraps then a second row", []int{13, 1}, 12, 3},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := &builder{ids: map[string]bool{}}
			for r, n := range tc.perRow {
				for i := 0; i < n; i++ {
					b.node(r, Component{ID: "n", Type: TypeBackend, Label: "x"})
				}
			}
			comps, cols := b.place()
			if cols != tc.wantCols {
				t.Errorf("cols %d, want %d", cols, tc.wantCols)
			}
			rows := map[int]bool{}
			for _, c := range comps {
				rows[c.Row] = true
			}
			if len(rows) != tc.wantRows {
				t.Errorf("rows %d, want %d", len(rows), tc.wantRows)
			}
		})
	}
}

// TestDiagram_RAI6_ArchifyChecker runs Archify's own layout checker (R-AI-6) on the goldens and on the v2 fixture. It skips
// when node or the archify.mjs script is absent (CI without Archify); DMZ_ARCHIFY_BIN overrides the script's path.
func TestDiagram_RAI6_ArchifyChecker(t *testing.T) {
	script := os.Getenv("DMZ_ARCHIFY_BIN")
	if script == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			t.Skip("no home directory for the archify checker")
		}
		script = filepath.Join(home, ".agents", "skills", "archify", "bin", "archify.mjs")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	if _, err := os.Stat(script); err != nil {
		t.Skipf("archify checker not found: %v", err)
	}
	inputs := map[string]func() []byte{
		"standalone":    func() []byte { return mustRead(t, filepath.Join("testdata", "standalone.architecture.json")) },
		"vip-ha node-a": func() []byte { return mustRead(t, filepath.Join("testdata", "vip-ha-node-a.architecture.json")) },
		"v2 fixture": func() []byte {
			b, err := Marshal(FromModel(load(t, filepath.Join("testdata", "v2-routes-vpn.yml"))))
			if err != nil {
				t.Fatal(err)
			}
			return b
		},
	}
	for name, get := range inputs {
		t.Run(name, func(t *testing.T) {
			file := filepath.Join(t.TempDir(), "diagram.json")
			if err := os.WriteFile(file, get(), 0o644); err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(node, script, "validate", "architecture", file).CombinedOutput()
			if err != nil {
				t.Errorf("archify checker: %v\n%s", err, out)
			}
		})
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}
