// SPDX-License-Identifier: GPL-2.0-only

package testutil

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

// PyRender is the formula's rendering of one config (tools/pyrender.py).
type PyRender struct {
	Snapshot map[string]string // golden file name -> text, plus "plan.json"
	Invalid  bool
	Crash    string
}

// RenderCase is a config to render with both implementations.
type RenderCase struct {
	Name string
	Doc  any
	File string // where the document was written
}

// PyRenderAll writes each document to a temp file, renders them all with the formula in one process and returns the results by case.
// It skips the test when python3 with PyYAML or the formula checkout is missing.
func PyRenderAll(t testing.TB, cases []Case) ([]RenderCase, map[string]PyRender) {
	t.Helper()
	if _, err := exec.Command("python3", "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skip("python3 with PyYAML not available")
	}
	if _, err := os.Stat(filepath.Join("..", "..", "..", "dmz-formula", "dmz", "model.py")); err != nil && os.Getenv("FORMULA") == "" {
		t.Skip("formula checkout not found (set FORMULA)")
	}
	dir := t.TempDir()
	var rc []RenderCase
	var files []string
	for i, c := range cases {
		f := filepath.Join(dir, strconv.Itoa(i)+".yml")
		if err := os.WriteFile(f, Marshal(c.Doc), 0o644); err != nil {
			t.Fatal(err)
		}
		rc = append(rc, RenderCase{c.Name, c.Doc, f})
		files = append(files, f)
	}
	cmd := exec.Command("python3", append([]string{"-I", filepath.Join("..", "..", "tools", "pyrender.py")}, files...)...)
	cmd.Stderr = os.Stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pyrender.py: %v", err)
	}
	res := map[string]PyRender{}
	for _, l := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		var x struct {
			File     string            `json:"file"`
			Snapshot map[string]string `json:"snapshot"`
			Invalid  bool              `json:"invalid"`
			Crash    string            `json:"crash"`
		}
		if err := json.Unmarshal([]byte(l), &x); err != nil {
			t.Fatalf("pyrender output: %v", err)
		}
		res[x.File] = PyRender{x.Snapshot, x.Invalid, x.Crash}
	}
	return rc, res
}
