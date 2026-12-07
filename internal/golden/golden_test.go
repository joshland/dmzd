// SPDX-License-Identifier: GPL-2.0-only

// Package golden holds the reference-data tests: the integrity of reference/ and the
// golden harnesses that hold dmzd's renderer and validator to the pinned formula output.
package golden

import (
	"encoding/json"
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

// Implemented is the set of plan components dmzd renders completely (set from render.Implemented by the implementation).
// While some are missing, the comparison covers only the files and services of the implemented components, so the test shows
// progress per component; when all are implemented, every byte of every file and of plan.json is compared.
var Implemented map[string]bool

// AllComponents are the plan components of the goldens.
var AllComponents = []string{"hold", "network", "firewall", "dhcp", "dns", "time", "bird", "vpn", "ha"}

func allImplemented() bool {
	for _, c := range AllComponents {
		if !Implemented[c] {
			return false
		}
	}
	return true
}

// restrict keeps the files and services of the implemented components, and a plan.json that says only what they say.
func restrict(files map[string][]byte) (map[string][]byte, error) {
	var plan map[string]any
	if err := json.Unmarshal(files["plan.json"], &plan); err != nil {
		return nil, fmt.Errorf("plan.json: %w", err)
	}
	out := map[string][]byte{}
	keep := map[string]bool{}
	fm, _ := plan["files"].(map[string]any)
	for path, v := range fm {
		comp, _ := v.(map[string]any)["component"].(string)
		if !Implemented[comp] {
			delete(fm, path)
			continue
		}
		keep[strings.ReplaceAll(strings.Trim(path, "/"), "/", "__")] = true
	}
	var svcs []any
	for _, v := range plan["services"].([]any) {
		if comp, _ := v.(map[string]any)["component"].(string); Implemented[comp] {
			svcs = append(svcs, v)
		}
	}
	plan["services"] = svcs
	delete(plan, "packages")
	delete(plan, "owned_globs")
	delete(plan, "vpn_namespaces")
	for name, b := range files {
		if keep[name] {
			out[name] = b
		}
	}
	pj, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return nil, err
	}
	out["plan.json"] = append(pj, '\n')
	return out, nil
}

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
			if RenderFunc == nil || len(Implemented) == 0 {
				t.Skip("renderer not implemented")
			}
			dir := filepath.Join(refDir(), "golden", name)
			if _, serr := os.Stat(dir); os.IsNotExist(serr) && os.Getenv("GOLDEN_UPDATE") == "1" && allImplemented() {
				// A new example: its golden directory is made here and filled by updateGolden below, from the renderer only.
				if err := os.MkdirAll(dir, 0o755); err != nil {
					t.Fatal(err)
				}
				t.Logf("golden directory created: %s", dir)
			}
			want, err := readDir(dir)
			if err != nil {
				t.Fatal(err)
			}
			got, err := RenderFunc(ex[name])
			if err != nil {
				t.Fatalf("render %s: %v", ex[name], err)
			}
			if os.Getenv("GOLDEN_UPDATE") == "1" && allImplemented() {
				updateGolden(t, filepath.Join(refDir(), "golden", name), got)
				return
			}
			if !allImplemented() {
				if want, err = restrict(want); err != nil {
					t.Fatal(err)
				}
				if got, err = restrict(got); err != nil {
					t.Fatal(err)
				}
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
			errPath := strings.TrimSuffix(c, ".yml") + ".errors"
			errs, err := ErrorsFunc(c)
			if err != nil {
				t.Fatalf("validate %s: %v", c, err)
			}
			got := ""
			for _, e := range errs {
				got += e + "\n"
			}
			// GOLDEN_UPDATE_ERRORS=1 writes the .errors of a case that has none, from the validator (never by hand); an existing file is compared.
			if _, serr := os.Stat(errPath); serr != nil && os.Getenv("GOLDEN_UPDATE_ERRORS") == "1" {
				if err := os.WriteFile(errPath, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				t.Logf("golden error written: %s", errPath)
			}
			wantB, err := os.ReadFile(errPath)
			if err != nil {
				t.Fatal(err)
			}
			if got != string(wantB) {
				t.Errorf("errors differ, first difference at %s", firstDiff(wantB, []byte(got)))
			}
		})
	}
}

// updateGolden writes what dmzd's renderer produced into a golden directory (`make golden-update`, GOLDEN_UPDATE=1): files that differ are
// rewritten, files the renderer no longer produces are removed, and each change is logged so that the review can compare the set of changed
// files with the set the change predicts (CLAUDE.md, "Changing the goldens"). Nothing here is hand-written; the renderer is the only source.
func updateGolden(t *testing.T, dir string, got map[string][]byte) {
	t.Helper()
	want, err := readDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range sortedKeys(got) {
		if old, ok := want[n]; ok && string(old) == string(got[n]) {
			continue
		}
		if err := os.WriteFile(filepath.Join(dir, n), got[n], 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("golden updated: %s/%s", filepath.Base(dir), n)
	}
	for _, n := range sortedKeys(want) {
		if _, ok := got[n]; !ok {
			if err := os.Remove(filepath.Join(dir, n)); err != nil {
				t.Fatal(err)
			}
			t.Logf("golden removed: %s/%s", filepath.Base(dir), n)
		}
	}
}
