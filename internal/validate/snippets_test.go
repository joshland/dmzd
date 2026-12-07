// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestSnippets_RCFG63_HATimingValidates is the snippet rule of docs/snippets/README.md for ha-timing.yml (a dmzd.yml part): merged with the node part of
// the shared-WAN example, whose own timing values it replaces, it validates with no warning.
func TestSnippets_RCFG63_HATimingValidates(t *testing.T) {
	ex, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	if err != nil {
		t.Fatal(err)
	}
	node, shared, err := config.Split(ex)
	if err != nil {
		t.Fatal(err)
	}
	snip, err := os.ReadFile(filepath.Join("..", "..", "docs", "snippets", "ha-timing.yml"))
	if err != nil {
		t.Fatal(err)
	}
	if i := strings.Index(string(shared), "\nha_timing:"); i >= 0 { // the split put the example's own takeback delay there (it comes last): the snippet replaces it
		shared = shared[:i+1]
	}
	merged, warns, err := config.MergeWarn(node, append(shared, snip...))
	if err != nil {
		t.Fatalf("the snippet does not merge: %v", err)
	}
	doc, err := config.Parse(merged)
	if err != nil {
		t.Fatal(err)
	}
	if len(warns) > 0 {
		t.Errorf("warnings: %v", warns)
	}
	if !strings.Contains(string(merged), "pivot_min_interval: 5") {
		t.Errorf("the snippet's values are not in the merged document:\n%s", merged)
	}
	if errs := Validate(doc); len(errs) > 0 {
		t.Errorf("the snippet does not validate: %v", errs)
	}
}
