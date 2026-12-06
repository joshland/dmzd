// SPDX-License-Identifier: GPL-2.0-only

package tfplan

import (
	"flag"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden plans under testdata")

func example(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", name))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func plans(t *testing.T) map[string][]Node {
	return map[string][]Node{
		"pair": {{"hosta", example(t, "gateway-ha-vpn.yml")}, {"hostb", example(t, "gateway-ha-vpn.yml")}},
		"one":  {{"edge1", example(t, "gateway-6in4.yml")}},
	}
}

// R-WEB-62: the text of a pair plan and a one-node plan is fixed (go test -update rewrites it).
func TestPlan_RWEB62_GoldenText(t *testing.T) {
	for name, nodes := range plans(t) {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "tf")
			res, err := Write(Options{Dir: dir, Nodes: nodes})
			if err != nil {
				t.Fatal(err)
			}
			for _, rel := range res.Files {
				if strings.HasPrefix(rel, "nodes/") {
					continue // the node files are the inputs, checked by the validator test
				}
				got, _ := os.ReadFile(filepath.Join(dir, rel))
				g := filepath.Join("testdata", name, rel)
				if *update {
					_ = os.MkdirAll(filepath.Dir(g), 0o755)
					if err := os.WriteFile(g, got, 0o644); err != nil {
						t.Fatal(err)
					}
					continue
				}
				want, err := os.ReadFile(g)
				if err != nil {
					t.Fatalf("%s: %v (run go test -update)", g, err)
				}
				gl, wl := strings.Split(string(got), "\n"), strings.Split(string(want), "\n")
				for i := range gl {
					if i >= len(wl) || gl[i] != wl[i] {
						w := ""
						if i < len(wl) {
							w = wl[i]
						}
						t.Fatalf("%s differs at line %d:\n got  %q\n want %q", g, i+1, gl[i], w)
					}
				}
				if len(gl) != len(wl) {
					t.Fatalf("%s differs in length", g)
				}
			}
		})
	}
}

// R-WEB-62: the folder is 0700, every file 0600.
func TestPlan_RWEB62_Modes(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tf")
	if _, err := Write(Options{Dir: dir, Nodes: plans(t)["pair"]}); err != nil {
		t.Fatal(err)
	}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		fi, _ := d.Info()
		want := fs.FileMode(0o600)
		if d.IsDir() {
			want = 0o700
		}
		if fi.Mode().Perm() != want {
			t.Errorf("%s: mode %o, want %o", p, fi.Mode().Perm(), want)
		}
		return nil
	})
}

// R-WEB-62: refusals write nothing, and nothing goes under /root.
func TestPlan_RWEB62_Refusals(t *testing.T) {
	n := plans(t)["one"]
	two := plans(t)["pair"]
	cases := []struct {
		name string
		o    Options
	}{
		{"under /root", Options{Dir: "/root/.dmzd/terraform", Nodes: n}},
		{"under /root deep", Options{Dir: "/root/x/../y", Nodes: n}},
		{"relative", Options{Dir: "tf", Nodes: n}},
		{"no node", Options{Dir: "/tmp/x"}},
		{"bad name", Options{Dir: "/tmp/x", Nodes: []Node{{"Bad Name", n[0].Doc}}}},
		{"same name", Options{Dir: "/tmp/x", Nodes: []Node{{"a", two[0].Doc}, {"a", two[1].Doc}}}},
		{"not yaml", Options{Dir: "/tmp/x", Nodes: []Node{{"a", []byte(": : [")}}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := Write(c.o); err == nil {
				t.Fatal("no error")
			}
		})
	}
	if _, err := os.Stat("/root/.dmzd/terraform"); err == nil {
		t.Fatal("wrote under /root")
	}
}

// R-WEB-62: every nodes/<name>.yml passes the CLI validator, byte for byte the reviewed text.
func TestPlan_RWEB62_NodeFilesValidate(t *testing.T) {
	for name, nodes := range plans(t) {
		dir := filepath.Join(t.TempDir(), name)
		if _, err := Write(Options{Dir: dir, Nodes: nodes}); err != nil {
			t.Fatal(err)
		}
		for _, n := range nodes {
			b, err := os.ReadFile(filepath.Join(dir, "nodes", n.Name+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			if string(b) != string(n.Doc) {
				t.Errorf("%s: node file differs from the input", n.Name)
			}
			if msgs := validate(b); len(msgs) > 0 {
				t.Errorf("%s/%s does not validate: %v", name, n.Name, msgs)
			}
		}
	}
}

// R-WEB-62: secrets are named, never valued; a value fed in appears in no file. A token placeholder is a placeholder.
func TestPlan_RWEB62_SecretsAreNamesOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tf")
	res, err := Write(Options{Dir: dir, Nodes: plans(t)["pair"]})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Secrets) == 0 {
		t.Fatal("the VPN example should name open secrets")
	}
	st, _ := os.ReadFile(filepath.Join(dir, "secrets.tf"))
	for _, s := range res.Secrets {
		if !strings.Contains(string(st), `key      = "`+s.Key+`"`) {
			t.Errorf("secrets.tf lacks %s", s.Key)
		}
	}
	// no value is an input of Write, so none can be in a file; the scan guards a future change
	for _, v := range []string{"s3cr3t-value-xyz", "tok_0123456789abcdef"} {
		_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			if d.IsDir() {
				return nil
			}
			b, _ := os.ReadFile(p)
			if strings.Contains(string(b), v) {
				t.Errorf("%s contains %q", p, v)
			}
			return nil
		})
	}
	tv, _ := os.ReadFile(filepath.Join(dir, "terraform.tfvars.example"))
	if !strings.Contains(string(tv), "PASTE-THE-TOKEN") {
		t.Error("tfvars example should hold placeholders only")
	}
	rd, _ := os.ReadFile(filepath.Join(dir, "README.md"))
	if !strings.Contains(string(rd), "dmzd token create terraform") {
		t.Error("README lacks the token command")
	}
}

// validate runs the core validator (not webbs.Validate: webbs imports this package for the review page's Terraform ending, R-WEB-62).
func validate(b []byte) []string {
	doc, err := config.Parse(b)
	if err != nil {
		return []string{err.Error()}
	}
	if _, err := model.Resolve(doc); err != nil {
		return []string{err.Error()}
	}
	return nil
}

// TestPlan_RWEB71_SecretsEnvNamesEveryVariableEmpty: secrets.env names the token of each node and every secret variable, each with an empty value, mode 0600.
func TestPlan_RWEB71_SecretsEnvNamesEveryVariableEmpty(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "tf")
	res, err := Write(Options{Dir: dir, Nodes: plans(t)["pair"]})
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "secrets.env")
	fi, err := os.Stat(p)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("secrets.env: %v %v", err, fi)
	}
	b, _ := os.ReadFile(p)
	want := []string{"TF_VAR_hosta_token=", "TF_VAR_hostb_token="}
	for _, s := range res.Secrets {
		want = append(want, "TF_VAR_secret_"+ident(s.Key)+"=")
	}
	lines := map[string]bool{}
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "TF_VAR_") {
			lines[l] = true
			if !strings.HasSuffix(l, "=") {
				t.Errorf("a value was written: %q", l)
			}
		}
	}
	for _, w := range want {
		if !lines[w] {
			t.Errorf("secrets.env lacks %s", w)
		}
	}
	if len(lines) != len(want) {
		t.Errorf("secrets.env has %d variables, want %d", len(lines), len(want))
	}
}
