// SPDX-License-Identifier: GPL-2.0-only

package alerts

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestCatalogue_ListsEveryAlertIdInCode: docs/admin/ALERT-CATALOGUE.md is the catalogue of record, so every AL-* id that non-test Go code names must have a
// row in its table, and every row must name an id the code raises.
func TestCatalogue_ListsEveryAlertIdInCode(t *testing.T) {
	root := filepath.Join("..", "..")
	idRe := regexp.MustCompile(`\bAL-[A-Z]+-[0-9]+\b`)
	inCode := map[string]string{}
	for _, dir := range []string{"internal", "cmd"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
				return err
			}
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			for _, id := range idRe.FindAllString(string(b), -1) {
				inCode[id] = p
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if len(inCode) == 0 {
		t.Fatal("found no AL-* id in the Go code: the walk is wrong")
	}
	doc, err := os.ReadFile(filepath.Join(root, "docs", "admin", "ALERT-CATALOGUE.md"))
	if err != nil {
		t.Fatal(err)
	}
	rowRe := regexp.MustCompile(`(?m)^\| (AL-[A-Z]+-[0-9]+) \|`)
	rows := map[string]bool{}
	for _, m := range rowRe.FindAllStringSubmatch(string(doc), -1) {
		rows[m[1]] = true
	}
	for id, where := range inCode {
		if !rows[id] {
			t.Errorf("%s (named in %s) has no row in docs/admin/ALERT-CATALOGUE.md", id, where)
		}
	}
	for id := range rows {
		if _, ok := inCode[id]; !ok {
			t.Errorf("docs/admin/ALERT-CATALOGUE.md lists %s, which no Go code raises", id)
		}
	}
}
