// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

var octMode = regexp.MustCompile(`^0o[0-7]+$`)

// R-APPLY-9. plan.json: sorted keys, indent 2, trailing newline; files keyed by path with mode as Python oct(), owner, group, component, sorted notify,
// validate (string or null); services in plan order with name, component, enabled, state; packages, owned_globs, vpn_namespaces sorted.
func TestPlanJSON_RAPPLY9(t *testing.T) {
	matches, _ := filepath.Glob(filepath.Join("..", "..", "reference", "golden", "*", "plan.json"))
	if len(matches) == 0 {
		t.Fatal("no goldens")
	}
	for _, g := range matches {
		name := filepath.Base(filepath.Dir(g))
		t.Run(name, func(t *testing.T) {
			want, err := os.ReadFile(g)
			if err != nil {
				t.Fatal(err)
			}
			example := name
			if _, err := os.Stat(filepath.Join("..", "..", "reference", "examples", example+".yml")); err != nil {
				example = "rig/" + strings.TrimPrefix(name, "rig-")
				if _, err := os.Stat(filepath.Join("..", "..", "reference", "examples", example+".yml")); err != nil {
					t.Skip("example not found for this golden")
				}
			}
			got := renderExample(t, example).JSON()
			if got != string(want) {
				t.Fatal("plan.json differs from the golden")
			}
			if !strings.HasSuffix(got, "}\n") || strings.HasSuffix(got, "\n\n") {
				t.Error("exactly one trailing newline")
			}
			// re-encoding with sorted keys and indent 2 gives the same bytes (so keys are sorted and the indent is two)
			var v any
			if err := json.Unmarshal([]byte(got), &v); err != nil {
				t.Fatal(err)
			}
			var buf bytes.Buffer
			enc := json.NewEncoder(&buf)
			enc.SetIndent("", "  ")
			enc.SetEscapeHTML(false)
			if err := enc.Encode(v); err != nil {
				t.Fatal(err)
			}
			if buf.String() != got {
				t.Error("keys are not sorted or the indent is not two spaces")
			}
			var pj struct {
				Files    map[string]map[string]any `json:"files"`
				Services []map[string]any          `json:"services"`
				Packages []string                  `json:"packages"`
				Globs    []string                  `json:"owned_globs"`
				VPN      []string                  `json:"vpn_namespaces"`
			}
			if err := json.Unmarshal([]byte(got), &pj); err != nil {
				t.Fatal(err)
			}
			for path, f := range pj.Files {
				if !strings.HasPrefix(path, "/") {
					t.Errorf("file key %q is not a path", path)
				}
				if m, _ := f["mode"].(string); !octMode.MatchString(m) {
					t.Errorf("%s mode %v is not a Python oct()", path, f["mode"])
				}
				for _, k := range []string{"owner", "group", "component", "notify", "validate"} {
					if _, ok := f[k]; !ok {
						t.Errorf("%s lacks %q", path, k)
					}
				}
				if v, ok := f["validate"]; ok && v != nil {
					if _, isStr := v.(string); !isStr {
						t.Errorf("%s validate is neither string nor null: %v", path, v)
					}
				}
				var notify []string
				for _, n := range f["notify"].([]any) {
					notify = append(notify, n.(string))
				}
				if !sort.StringsAreSorted(notify) {
					t.Errorf("%s notify %v is not sorted", path, notify)
				}
			}
			for _, s := range pj.Services {
				if len(s) != 4 {
					t.Errorf("service keys: %v", s)
				}
				for _, k := range []string{"name", "component", "enabled", "state"} {
					if _, ok := s[k]; !ok {
						t.Errorf("service lacks %q: %v", k, s)
					}
				}
			}
			for what, l := range map[string][]string{"packages": pj.Packages, "owned_globs": pj.Globs, "vpn_namespaces": pj.VPN} {
				if !sort.StringsAreSorted(l) {
					t.Errorf("%s not sorted: %v", what, l)
				}
			}
		})
	}
}
