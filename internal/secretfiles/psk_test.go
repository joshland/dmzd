// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// R-SEC-59. TestPSK_RSEC59_ValueIsOneToken: whatever the file holds, the value after `secret = ` has only characters strongSwan's lexer reads as one word
// (no space, `#`, `{`, `}`, `"`), and strongSwan's own encoded forms are kept.
func TestPSK_RSEC59_ValueIsOneToken(t *testing.T) {
	word := regexp.MustCompile(`^0[sx][A-Za-z0-9+/=]+$`)
	for _, in := range []string{"plain", "two words", "a#b", "} } connections { x {", `"quoted"`, "tab\there", "ünïcode", "0xZZ", "0s!!", "  padded  \n"} {
		if v := PSKValue(in); !word.MatchString(v) {
			t.Errorf("%q -> %q", in, v)
		}
	}
	for _, in := range []string{"0x00ff", "0sc2VjcmV0", "0sc2VjcmV0dA=="} {
		if v := PSKValue(in + "\n"); v != in {
			t.Errorf("%q -> %q, want it kept", in, v)
		}
	}
	if PSKValue(" \n") != "" {
		t.Error("an empty file must stay empty (R-APPLY-63 warns)")
	}
	for in, want := range map[string]bool{"plain-key": false, "two words": false, "a#b": true, "a  b": true, "a\tb": true, "a}b": true, `a"b`: true, "0x00ff": false} {
		if got := PSKMeaningChanged(in); got != want {
			t.Errorf("PSKMeaningChanged(%q) = %v, want %v", in, got, want)
		}
	}
}

// R-SEC-59. TestCheckValue_RSEC59_WritersRefuseSyntax: a new PSK or VRRP password with a character its configuration file reads as syntax is refused by Write,
// with a message that does not repeat the value; other keys are not concerned.
func TestCheckValue_RSEC59_WritersRefuseSyntax(t *testing.T) {
	dir := t.TempDir()
	for _, tc := range []struct {
		key, value string
		ok         bool
	}{
		{KeyIPsecPSK, "a long ordinary key with spaces", true},
		{KeyIPsecPSK, "abc}def", false},
		{KeyIPsecPSK, "abc#def", false},
		{KeyIPsecPSK, `abc"def`, false},
		{KeyIPsecPSK, "abc\tdef", false},
		{KeyHAAuth, "a1b2c3d4", true},
		{KeyHAAuth, "a b", false},
		{KeyHAAuth, "ab!c", false},
		{KeyHAAuth, "ab}c", false},
		{KeyDDNS, "anything#{}", true},
	} {
		why := CheckValue(tc.key, []byte(tc.value))
		if (why == "") != tc.ok || strings.Contains(why, tc.value) {
			t.Errorf("%s %q: %q", tc.key, tc.value, why)
		}
		if tc.key != KeyIPsecPSK || tc.ok {
			continue
		}
		real := filepath.Join(dir, "x.psk")
		if err := Write(tc.key, DirIPsec+"/x.psk", real, []byte(tc.value), true); err == nil || strings.Contains(err.Error(), tc.value) {
			t.Errorf("Write %q: %v", tc.value, err)
		}
		if _, err := os.Stat(real); err == nil {
			t.Errorf("Write %q left a file", tc.value)
		}
	}
}
