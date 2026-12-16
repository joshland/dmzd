// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func hostnameCases(t *testing.T, cases []struct{ name, edit, want string }) {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			doc, err := config.Parse([]byte(strings.Replace(string(b), "hostname: fw-a\n", c.edit, 1)))
			if err != nil {
				t.Fatal(err)
			}
			errs := strings.Join(Validate(doc), "\n")
			if c.want == "" && errs != "" || c.want != "" && !strings.Contains(errs, c.want) {
				t.Errorf("errors:\n%s\nwant %q", errs, c.want)
			}
		})
	}
}

// R-VAL-20 (Q-CFG-16): the hostname is one label or a full name of such labels, at most 63 characters.
func TestHostname_RVAL20_FullName(t *testing.T) {
	bad := "required, lowercase letters/digits/hyphens"
	hostnameCases(t, []struct{ name, edit, want string }{
		{"one label", "hostname: fw-a\n", ""},
		{"a full name", "hostname: gw1.example.net\n", ""},
		{"63 characters", "hostname: " + strings.Repeat("a", 50) + ".example.net\n", ""},
		{"64 characters", "hostname: " + strings.Repeat("a", 52) + ".example.net\n", bad},
		{"a trailing dot", "hostname: gw1.example.net.\n", bad},
		{"an empty label", "hostname: gw1..example.net\n", bad},
		{"capitals", "hostname: GW1.example.net\n", bad},
		{"a label ending in a hyphen", "hostname: gw1-.example.net\n", bad},
	})
}

// R-CFG-65 (Q-CFG-16): prompt is short or full, schema 2 only.
func TestPrompt_RCFG65_Values(t *testing.T) {
	hostnameCases(t, []struct{ name, edit, want string }{
		{"full", "hostname: fw-a\nschema_version: 2\nprompt: full\n", ""},
		{"short", "hostname: fw-a\nschema_version: 2\nprompt: short\n", ""},
		{"another word", "hostname: fw-a\nschema_version: 2\nprompt: long\n", "prompt: must be 'short' or 'full'"},
		{"schema 1", "hostname: fw-a\nprompt: full\n", "prompt: needs schema_version: 2"},
	})
}
