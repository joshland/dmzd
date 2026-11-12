// SPDX-License-Identifier: GPL-2.0-only

package pyyaml_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/pyyaml"
)

// dumpOrUnsupported is Dump, except that the two panics the emitter documents as "not supported" (a line break inside a string, an empty or very long
// mapping key) come back as ok == false. Any other panic is a crash and goes on.
func dumpOrUnsupported(v any) (out string, ok bool) {
	defer func() {
		if r := recover(); r != nil {
			msg, _ := r.(string)
			if strings.Contains(msg, "does not support") {
				ok = false
				return
			}
			panic(r)
		}
	}()
	return pyyaml.Dump(v), true
}

// FuzzDump (A-4b): Dump of any string as a scalar, a mapping value, a sequence element and a key never panics beyond the documented refusals, and what it writes
// reads back as the same string through the config parser. The seeds are every line of the examples and of the golden_errors documents, so the corpus is
// the scalars the product writes.
func FuzzDump(f *testing.F) {
	for _, g := range []string{"../../reference/examples/*.yml", "../../reference/golden_errors/*.yml"} {
		files, _ := filepath.Glob(g)
		for _, p := range files {
			b, err := os.ReadFile(p)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(b), "\n") {
				f.Add(line)
				if _, v, ok := strings.Cut(line, ": "); ok {
					f.Add(strings.TrimSpace(v))
				}
			}
		}
	}
	f.Fuzz(func(t *testing.T, s string) {
		if text, ok := dumpOrUnsupported(pyyaml.M("k", s, "list", []any{s, 1, true}, "nested", pyyaml.M("n", s))); ok && utf8.ValidString(s) {
			v, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatalf("Dump(%q) wrote YAML that does not parse: %v\n%s", s, err, text)
			}
			m, _ := v.(*config.Map)
			if got, _ := m.Get("k"); got != s {
				t.Fatalf("Dump(%q) read back as %#v\n%s", s, got, text)
			}
		}
		if text, ok := dumpOrUnsupported(s); ok && utf8.ValidString(s) {
			v, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatalf("Dump(%q) as a scalar does not parse: %v\n%s", s, err, text)
			}
			if v != any(s) {
				t.Fatalf("scalar %q read back as %#v\n%s", s, v, text)
			}
		}
		dumpOrUnsupported(pyyaml.M(s, 1))
		dumpOrUnsupported([]any{s})
	})
}
