// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"os"
	"path/filepath"
	"testing"
)

// TestFlowRepro_RWEB45_PairedImportEditCheck is the owner's report (bug_reports/report-24.md): a paired import converts, loads, and the editor's Check or Save
// answers a bare "bad request". The post of the editor's form is measured.
func TestFlowRepro_RWEB45_PairedImportEditCheck(t *testing.T) {
	a, _, _ := pairUp(t)
	mine := convertFixture(t, "pair.xml", map[string]string{"ix1": "02:00:00:00:00:02"}, "a") // ix0 and ha0 stay placeholders
	peer := convertFixture(t, "pair.xml", map[string]string{"ix1": "02:00:00:00:00:12"}, "b")
	rec := a.loadConverted(mine, peer)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("load = %d %s", rec.Code, rec.Body.String())
	}
	page := okResponse(t, "GET /edit", a.do(http.MethodGet, "/edit", nil, nil), false)
	pf := formAt(t, page, "/edit/check")
	t.Logf("posted editor body: %d bytes (cap was %d)", len(pf.Fields.Encode()), 64<<10)
	okResponse(t, "check", a.postForm(pf), false)
	sv := formAt(t, page, "/edit/save")
	okResponse(t, "save", a.postForm(sv), false)
}

// TestFlowRepro_RWEB45_Samples measures the posted editor body of the owner's real exports when they are present (they are not in git).
func TestFlowRepro_RWEB45_Samples(t *testing.T) {
	paths, _ := filepath.Glob("../../samples/*/*.xml") // the owner's exports, git-ignored: none in CI
	if len(paths) == 0 {
		t.Skip("no samples here")
	}
	for _, p := range paths {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		c := convertBytes(t, b, nil, "")
		f := newFlow(t, 3)
		f.login("testcode")
		if rec := f.loadConverted(c, convOut{}); rec.Code != http.StatusSeeOther {
			t.Fatalf("load %s = %d", p, rec.Code)
		}
		page := okResponse(t, "GET /edit", f.do(http.MethodGet, "/edit", nil, nil), false)
		pf := formAt(t, page, "/edit/check")
		t.Logf("%s: yaml %d, report %d, editor post %d bytes (cap 65536)", p, len(c.YAML), len(c.Report), len(pf.Fields.Encode()))
		okResponse(t, "check "+p, f.postForm(pf), false)
	}
}
