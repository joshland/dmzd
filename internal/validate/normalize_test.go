// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestSchemaVersion_RVAL436 checks the one place the validator reads schema_version: the integers 2 and 3 have the schema 2 features (R-CFG-68: 3 is
// schema 2 with the layout of Q-CFG-18 and Q-CFG-20); absent and 1 are schema 1; anything else, a newer schema among them, is invalid and not schema 2.
func TestSchemaVersion_RVAL436(t *testing.T) {
	for _, c := range []struct {
		doc  string
		ok   bool
		isV2 bool
	}{
		{"hostname: a\n", true, false},
		{"schema_version: 1\n", true, false},
		{"schema_version: 2\n", true, true},
		{"schema_version: 3\n", true, true},
		{"schema_version: 4\n", false, false},
		{"schema_version: 0\n", false, false},
		{"schema_version: \"2\"\n", false, false},
		{"schema_version: 2.0\n", false, false},
		{"schema_version: true\n", false, false},
		{"schema_version:\n", false, false},
	} {
		doc, err := config.Parse([]byte(c.doc))
		if err != nil {
			t.Fatal(err)
		}
		d := doc.(dict)
		if got := schemaVersionOK(d); got != c.ok {
			t.Errorf("%q: schemaVersionOK = %v, want %v", c.doc, got, c.ok)
		}
		if got := isV2(d); got != c.isV2 {
			t.Errorf("%q: isV2 = %v, want %v", c.doc, got, c.isV2)
		}
	}
}
