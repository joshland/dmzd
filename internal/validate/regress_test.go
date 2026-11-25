// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestRegress_FieldShapedFiles is the validator's regression corpus (owner, 2026-11-24: "Be sure we have some yaml validators regression tests in
// the fast path"): every testdata/regress/<case>.yml is validated and its errors, one per line, must equal <case>.errors exactly (an empty file:
// it validates). The corpus holds the shapes real files take (migrated exports, field edits) and every validator defect found in the field, so a
// change in a message or a rule shows up here. Unlike reference/golden_errors (the owner's), this corpus is the project's to extend.
// REGRESS_UPDATE=1 writes the .errors of a case that has none, from the validator (never by hand); an existing file is compared.
func TestRegress_FieldShapedFiles(t *testing.T) {
	cases, err := filepath.Glob(filepath.Join("testdata", "regress", "*.yml"))
	if err != nil || len(cases) == 0 {
		t.Fatalf("no cases in testdata/regress (%v)", err)
	}
	for _, c := range cases {
		name := strings.TrimSuffix(filepath.Base(c), ".yml")
		t.Run(name, func(t *testing.T) {
			b, err := os.ReadFile(c)
			if err != nil {
				t.Fatal(err)
			}
			doc, err := config.Parse(b)
			if err != nil {
				t.Fatalf("does not parse: %v", err)
			}
			if doc == nil {
				doc = config.NewMap()
			}
			var got string
			for _, e := range Validate(doc) {
				got += e + "\n"
			}
			ep := strings.TrimSuffix(c, ".yml") + ".errors"
			want, err := os.ReadFile(ep)
			if os.IsNotExist(err) && os.Getenv("REGRESS_UPDATE") == "1" {
				if err := os.WriteFile(ep, []byte(got), 0o644); err != nil {
					t.Fatal(err)
				}
				t.Logf("wrote %s", ep)
				return
			}
			if err != nil {
				t.Fatalf("%s: %v (REGRESS_UPDATE=1 writes a missing one)", ep, err)
			}
			if got != string(want) {
				t.Errorf("errors differ\n got:\n%s\nwant:\n%s", got, want)
			}
		})
	}
}
