// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"encoding/base64"
	"regexp"
	"strings"
)

// PSK values in swanctl.conf (R-IPSEC-11, R-SEC-59). strongSwan reads `secret = <value>` with its settings lexer: an unquoted value ends at `#`, `}` or
// a line break, `"` starts a quoted string, and the words of a value are joined with one space. A key is therefore written as `0s<base64>`, which
// holds any byte, unless it already is one of strongSwan's own encoded forms (`0x<hex>`, `0s<base64>`), which strongSwan decodes as it always did.
var (
	pskHex = regexp.MustCompile(`^0x([0-9A-Fa-f]{2})+$`)
	pskB64 = regexp.MustCompile(`^0s[A-Za-z0-9+/]+={0,2}$`)
)

// PSKValue is the text after `secret = ` for the content of a PSK file: the content without surrounding whitespace, as before, then encoded.
func PSKValue(content string) string {
	k := strings.TrimSpace(content)
	if k == "" || pskHex.MatchString(k) || pskB64.MatchString(k) {
		return k
	}
	return "0s" + base64.StdEncoding.EncodeToString([]byte(k))
}

// PSKMeaningChanged reports a PSK file whose key strongSwan read differently before 2.5.8 (R-SEC-59): before, a `#` cut it short, `{`, `}` or `"`
// broke the file, and a tab or a run of spaces became one space. Both ends must hold the same key; the apply warns so the other end is checked.
func PSKMeaningChanged(content string) bool {
	k := strings.TrimSpace(content)
	if k == "" || pskHex.MatchString(k) || pskB64.MatchString(k) {
		return false
	}
	for _, w := range strings.Split(k, " ") {
		if w == "" || !plainWord(w) {
			return true
		}
	}
	return false
}

func plainWord(w string) bool {
	for _, c := range w {
		if c < '!' || c > '~' || c == '#' || c == '{' || c == '}' || c == '"' {
			return false
		}
	}
	return true
}

// CheckValue refuses a new value for a key whose file content goes into a configuration file (R-SEC-59): an IPsec PSK takes no `{`, `}`, `#`, `"`
// or control character, a VRRP password (keepalived's auth_pass, R-HA-1) only printable ASCII without whitespace, `{`, `}`, `#`, `!` or `"`.
// The answer names the rule, never the value.
func CheckValue(key string, value []byte) string {
	s := strings.TrimSpace(string(value))
	switch key {
	case KeyIPsecPSK:
		for _, c := range s {
			if c < ' ' || c == 0x7f || strings.ContainsRune(`{}#"`, c) {
				return "a pre-shared key may not contain { } # \" or a control character"
			}
		}
	case KeyHAAuth:
		for _, c := range s {
			if c <= ' ' || c > '~' || strings.ContainsRune(`{}#!"`, c) {
				return "the VRRP password is printable ASCII without spaces or { } # ! \""
			}
		}
	}
	return ""
}
