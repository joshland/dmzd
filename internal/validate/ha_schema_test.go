// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

const haSchemaMsg = "ha.enabled: a schema 1 document cannot enable HA: move it to schema_version: 2 (Q-HA-23)"

// R-HA-32, Q-HA-23: a schema 1 document with ha.enabled: true is refused with a message to move to schema 2. The HA reference examples are schema 2 and
// valid; the same documents without schema_version are refused, the bird-WAN one too (R-HA-22, Q-HA-24: no exception), and a document that is wrong in
// other ways keeps its own error list (reference/golden_errors).
func TestHA_RHA32_QHA23_Schema1Refused(t *testing.T) {
	for _, ex := range []string{"gateway-ha-6in4", "gateway-ha-vpn", "gateway-ha-shared-wan", "gateway-ha-shared-wan-lab", "gateway-ha-shared-wan-secondary", "gateway-bird-ha"} {
		t.Run(ex, func(t *testing.T) {
			b, err := os.ReadFile("../../reference/examples/" + ex + ".yml")
			if err != nil {
				t.Fatal(err)
			}
			src := string(b)
			if !strings.Contains(src, "\nschema_version: 2\n") {
				t.Fatal("the example is not a schema 2 document")
			}
			doc, err := config.Parse([]byte(src))
			if err != nil {
				t.Fatal(err)
			}
			if errs := Validate(doc); len(errs) != 0 {
				t.Fatalf("the schema 2 example is refused: %v", errs)
			}
			v1, err := config.Parse([]byte(v1Form(src)))
			if err != nil {
				t.Fatal(err)
			}
			if got := Validate(v1); len(got) != 1 || got[0] != haSchemaMsg {
				t.Fatalf("the schema 1 form is not refused with the Q-HA-23 message: %v", got)
			}
		})
	}
	t.Run("other errors keep their list", func(t *testing.T) {
		b, err := os.ReadFile("../../reference/golden_errors/ha-same.yml")
		if err != nil {
			t.Fatal(err)
		}
		doc, _ := config.Parse(b)
		for _, e := range Validate(doc) {
			if e == haSchemaMsg {
				t.Fatalf("the Q-HA-23 message is added to a document with other errors")
			}
		}
	})
}

// v1Form is a schema 2 example as a schema 1 document. A VIP pair's ha.sync_key_file (Q-HA-27) is a schema 2 key and goes too; a shared-WAN pair keeps it (schema 1 allows it there).
func v1Form(src string) string {
	src = strings.Replace(src, "\nschema_version: 2\n", "\n", 1)
	if !strings.Contains(src, "shared: true") {
		src = strings.Replace(src, "  sync_key_file: /etc/dmz/ha/sync.key\n", "", 1)
	}
	return src
}
