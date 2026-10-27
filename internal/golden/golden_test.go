// SPDX-License-Identifier: GPL-2.0-only

// Package golden holds the reference-data tests: the integrity of reference/ and the
// golden harnesses that hold dmzd's renderer and validator to the pinned formula output.
package golden

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// RenderFunc renders one config file into the golden layout: one entry per rendered file
// (path with "/" replaced by "__", leading "/" stripped) plus "plan.json".
// A nil error with a nil map is not allowed. Set to the real renderer by task T4/T5.
var RenderFunc func(configPath string) (map[string][]byte, error)

// ErrorsFunc validates one config file and returns the error list in order, one string
// per error, without trailing newlines (the .errors file is each followed by "\n").
// Set to the real validator by task T2.
var ErrorsFunc func(configPath string) ([]string, error)

func refDir() string { return filepath.Join("..", "..", "reference") }

// exampleNames maps golden directory name to config path: examples/X.yml -> X, examples/rig/X.yml -> rig-X.
func exampleNames(t testing.TB) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, pat := range []struct{ glob, prefix string }{
		{"examples/*.yml", ""}, {"examples/rig/*.yml", "rig-"},
	} {
		files, err := filepath.Glob(filepath.Join(refDir(), pat.glob))
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range files {
			out[pat.prefix+strings.TrimSuffix(filepath.Base(f), ".yml")] = f
		}
	}
	return out
}

func sortedKeys[V any](m map[string]V) []string {
	k := make([]string, 0, len(m))
	for s := range m {
		k = append(k, s)
	}
	sort.Strings(k)
	return k
}

func TestReferenceCommit(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(refDir(), "COMMIT"))
	if err != nil {
		t.Fatalf("reference/COMMIT: %v (run make sync-reference)", err)
	}
	first := strings.SplitN(string(b), "\n", 2)[0]
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(first) {
		t.Fatalf("reference/COMMIT line 1 is %q, want a 40-hex commit hash", first)
	}
}

func TestReferenceExamplesHaveGoldens(t *testing.T) {
	ex := exampleNames(t)
	if len(ex) == 0 {
		t.Fatal("no reference examples")
	}
	entries, err := os.ReadDir(filepath.Join(refDir(), "golden"))
	if err != nil {
		t.Fatal(err)
	}
	dirs := map[string]bool{}
	for _, e := range entries {
		if e.IsDir() {
			dirs[e.Name()] = true
		}
	}
	for n := range ex {
		if !dirs[n] {
			t.Errorf("example %s has no golden directory", n)
		}
	}
	for n := range dirs {
		if _, ok := ex[n]; !ok {
			t.Errorf("golden directory %s has no example", n)
		}
	}
}

func readDir(dir string) (map[string][]byte, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		out[e.Name()] = b
	}
	return out, nil
}

// firstDiff describes the first differing line of two texts.
func firstDiff(want, got []byte) string {
	w := strings.Split(string(want), "\n")
	g := strings.Split(string(got), "\n")
	for i := 0; i < len(w) || i < len(g); i++ {
		var wl, gl string
		wok, gok := i < len(w), i < len(g)
		if wok {
			wl = w[i]
		}
		if gok {
			gl = g[i]
		}
		if wok != gok || wl != gl {
			return fmt.Sprintf("line %d:\n  want: %q\n  got:  %q", i+1, wl, gl)
		}
	}
	return "no line difference"
}

// compareTrees reports missing, extra and differing files, and the first differing line of each.
func compareTrees(want, got map[string][]byte) []string {
	var probs []string
	for _, n := range sortedKeys(want) {
		g, ok := got[n]
		switch {
		case !ok:
			probs = append(probs, "missing file: "+n)
		case string(g) != string(want[n]):
			probs = append(probs, fmt.Sprintf("differs: %s, first difference at %s", n, firstDiff(want[n], g)))
		}
	}
	for _, n := range sortedKeys(got) {
		if _, ok := want[n]; !ok {
			probs = append(probs, "extra file: "+n)
		}
	}
	return probs
}

func TestGoldenRender(t *testing.T) {
	ex := exampleNames(t)
	for _, name := range sortedKeys(ex) {
		t.Run(name, func(t *testing.T) {
			if RenderFunc == nil {
				t.Skip("renderer not implemented")
			}
			want, err := readDir(filepath.Join(refDir(), "golden", name))
			if err != nil {
				t.Fatal(err)
			}
			got, err := RenderFunc(ex[name])
			if err != nil {
				t.Fatalf("render %s: %v", ex[name], err)
			}
			for _, p := range compareTrees(want, got) {
				t.Error(p)
			}
		})
	}
}

func TestGoldenErrors(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join(refDir(), "golden_errors", "*.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cases) == 0 {
		t.Fatal("no error cases in reference/golden_errors")
	}
	for _, c := range cases {
		name := strings.TrimSuffix(filepath.Base(c), ".yml")
		t.Run(name, func(t *testing.T) {
			if ErrorsFunc == nil {
				t.Skip("validator not implemented")
			}
			wantB, err := os.ReadFile(strings.TrimSuffix(c, ".yml") + ".errors")
			if err != nil {
				t.Fatal(err)
			}
			errs, err := ErrorsFunc(c)
			if err != nil {
				t.Fatalf("validate %s: %v", c, err)
			}
			got := ""
			for _, e := range errs {
				got += e + "\n"
			}
			if got != string(wantB) {
				t.Errorf("errors differ, first difference at %s", firstDiff(wantB, []byte(got)))
			}
		})
	}
}
