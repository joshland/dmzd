// SPDX-License-Identifier: GPL-2.0-only

package opnsense

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// R-WEB-16 (Q-MIG-3, planned): the migrator keeps compiling for the browser, so webbs can run it on the admin's machine and the file never leaves.
// The test builds cmd/dmzd-migrate-wasm for js/wasm; running it needs a JavaScript engine, which the rig or the owner's browser provides.
func TestMigrate_RWEB16_BuildsForTheBrowser(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-build: skipped with -short")
	}
	out := filepath.Join(t.TempDir(), "migrate.wasm")
	cmd := exec.Command("go", "build", "-o", out, "../../../cmd/dmzd-migrate-wasm")
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build for js/wasm: %v\n%s", err, b)
	}
	if fi, err := os.Stat(out); err != nil || fi.Size() < 1<<20 {
		t.Fatalf("no wasm produced: %v", err)
	}
}

// R-WEB-16: the module, run by node as a browser would run it, gives the same gateway.yml, report and counts as the native Convert, and the
// gateway.yml carries no credential value of the export (the fixtures hold passwords, a pre-shared key and a certificate private key).
func TestMigrate_RWEB16_WasmMatchesNative(t *testing.T) {
	if testing.Short() {
		t.Skip("cross-build: skipped with -short")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	dir := t.TempDir()
	mod := filepath.Join(dir, "migrate.wasm")
	build := exec.Command("go", "build", "-o", mod, "../../../cmd/dmzd-migrate-wasm")
	build.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if b, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build for js/wasm: %v\n%s", err, b)
	}
	goroot, err := exec.Command("go", "env", "GOROOT").Output()
	if err != nil {
		t.Fatal(err)
	}
	execJS := filepath.Join(strings.TrimSpace(string(goroot)), "lib", "wasm", "wasm_exec.js")
	macs := map[string]string{"ix0": "02:00:00:00:00:01", "ix1": "02:00:00:00:00:02"}
	macJSON, _ := json.Marshal(macs)
	for _, file := range []string{"testdata/pair.xml", "testdata/nat-routes.xml", "testdata/bgp.xml"} {
		t.Run(file, func(t *testing.T) {
			data, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			want, err := Convert(data, Options{MACs: macs, Source: "config.xml", Page: true}) // the page asks for Page (R-WEB-38)
			if err != nil {
				t.Fatal(err)
			}
			out, err := exec.Command(node, "wasmrun/run.mjs", execJS, mod, file, string(macJSON)).Output()
			if err != nil {
				t.Fatalf("node: %v", err)
			}
			var got struct {
				YAML, Report string
				Errors       []string
				Mapped       int
				Review       int
				Unmapped     int
				Error        string
			}
			if err := json.Unmarshal(out, &got); err != nil {
				t.Fatalf("result: %v: %.200s", err, out)
			}
			if got.Error != "" {
				t.Fatal(got.Error)
			}
			if got.YAML != want.YAML || got.Report != want.Report.Markdown() {
				t.Error("the browser module and the native migrator differ")
			}
			if got.Mapped != want.Report.Count(Mapped) || got.Review != want.Report.Count(Review) || got.Unmapped != want.Report.Count(Unmapped) {
				t.Errorf("counts %d/%d/%d, want %d/%d/%d", got.Mapped, got.Review, got.Unmapped, want.Report.Count(Mapped), want.Report.Count(Review), want.Report.Count(Unmapped))
			}
			// every secret-looking element value of the export stays out of both outputs
			for _, v := range secretValues(t, data) {
				if strings.Contains(got.YAML, v) || strings.Contains(got.Report, v) {
					t.Errorf("a credential value of the export reached the output: %.3s...", v)
				}
			}
		})
	}
}

// secretValues are the values of the elements whose name says password, key, secret or certificate in an export, longer than 5 bytes.
func secretValues(t *testing.T, data []byte) []string {
	t.Helper()
	root, err := parseTree(strings.NewReader(string(data)))
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	var walk func(n *Node)
	re := regexp.MustCompile(`(?i)pass|secret|^key$|psk|private|^prv$|^crt$|cert|authkey|md5`)
	walk = func(n *Node) {
		if len(n.Kids) == 0 && re.MatchString(n.Name) && len(strings.TrimSpace(n.Text)) > 5 {
			out = append(out, strings.TrimSpace(n.Text))
		}
		for _, c := range n.Kids {
			walk(c)
		}
	}
	walk(root)
	return out
}
