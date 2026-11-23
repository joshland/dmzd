// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

// R-CFG-55: the draft of `dmzctl host adopt` is a schema 2 document, and it validates as one.
func TestAdopt_RCFG55_DraftIsSchema2(t *testing.T) {
	n, _ := ParseNet("fw", twoNics, routeStatic, resolv, "203.0.113.2")
	d := MakeDraft(n, "2026-11-23")
	doc, err := config.Parse([]byte(d.YAML))
	if err != nil {
		t.Fatal(err)
	}
	if v, _ := doc.(*config.Map).Get("schema_version"); v != int64(2) {
		t.Errorf("schema_version = %v, want 2:\n%s", v, d.YAML)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatalf("the schema 2 draft must validate: %v\n%s", err, d.YAML)
	}
	if !m.V2 {
		t.Error("the model of the draft is not schema 2")
	}
}
