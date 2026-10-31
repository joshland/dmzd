// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// R-SEC-5. TestSEC_RSEC5_NamesRejectTrailingNewline: a name with a trailing newline is refused (the check matches the whole string).
func TestSEC_RSEC5_NamesRejectTrailingNewline(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "reference", "examples", "gateway-ha-6in4.yml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	parse := func(s string) any {
		t.Helper()
		doc, err := config.Parse([]byte(s))
		if err != nil {
			t.Fatal(err)
		}
		return doc
	}
	if errs := Validate(parse(text)); len(errs) != 0 {
		t.Fatalf("the example is not valid: %v", errs)
	}
	tests := []struct{ name, from, to string }{
		{"hostname", "hostname: fw-a", `hostname: "fw-a\n"`},
		{"wan name", "name: wan0", `name: "wan0\n"`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if !strings.Contains(text, tc.from) {
				t.Skipf("example has no %q", tc.from)
			}
			mut := strings.Replace(text, tc.from, tc.to, 1)
			if errs := Validate(parse(mut)); len(errs) == 0 {
				t.Errorf("%s with a trailing newline is accepted", tc.name)
			}
		})
	}
}
