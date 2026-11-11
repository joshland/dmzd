// SPDX-License-Identifier: GPL-2.0-only

package validate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// TestHostLabel_QCFG8_IntegerIsAHostname: an integer is a valid hostname, reservation hostname and peer name (Q-CFG-8, R-VAL-20,
// R-VAL-213, R-VAL-274); a float, a boolean, a negative number and a number with no label shape stay refused.
func TestHostLabel_QCFG8_IntegerIsAHostname(t *testing.T) {
	cases := []struct {
		file, from, to string
		want           string // "" = no error
	}{
		{"hostname-int", "hostname: 123", "hostname: 12345", ""},
		{"hostname-int", "hostname: 123", "hostname: 0", ""},
		{"hostname-int", "hostname: 123", "hostname: 12.5", "hostname: required, lowercase letters/digits/hyphens"},
		{"hostname-int", "hostname: 123", "hostname: true", "hostname: required, lowercase letters/digits/hyphens"},
		{"hostname-int", "hostname: 123", "hostname: -5", "hostname: required, lowercase letters/digits/hyphens"},
		{"reservation-hostname-int", "hostname: 12345", "hostname: 12345", ""},
		{"reservation-hostname-int", "hostname: 12345", "hostname: 1.5", "lan.dhcp.reservations[0].hostname: invalid hostname '1.5'"},
		{"vpn-peer-name-int", "name: 12345", "name: 12345", ""},
		{"vpn-peer-name-int", "name: 12345", "name: 1.5", "vpn.hq.tunnels[hqwg].peers[0].name: required, lowercase letters/digits/hyphens"},
	}
	for _, c := range cases {
		t.Run(c.file+"/"+c.to, func(t *testing.T) {
			b, err := os.ReadFile(filepath.Join("testdata", c.file+".yml"))
			if err != nil {
				t.Fatal(err)
			}
			text := string(b)
			if c.file == "hostname-int" {
				text = strings.Replace(text, "\nhostname: 123\n", "\n"+c.to+"\n", 1)
			} else {
				text = strings.Replace(text, c.from, c.to, 1)
			}
			doc, err := config.Parse([]byte(text))
			if err != nil {
				t.Fatal(err)
			}
			errs := Validate(doc)
			got := strings.Join(errs, "\n")
			if got != c.want {
				t.Errorf("errors = %q, want %q", got, c.want)
			}
		})
	}
}

// TestHostLabel_QCFG8_Text: an integer label is its decimal string, so 7 and "7" are one name.
func TestHostLabel_QCFG8_Text(t *testing.T) {
	for _, c := range []struct {
		in   any
		want string
		ok   bool
	}{{int64(7), "7", true}, {"7", "7", true}, {"Ab", "Ab", true}, {int64(-1), "", false}, {true, "", false}, {1.5, "", false}, {nil, "", false}} {
		got, ok := hostLabel(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("hostLabel(%#v) = %q, %v; want %q, %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
