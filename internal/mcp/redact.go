// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"fmt"
	"regexp"
	"strings"
)

// Redaction (R-AI-2, R-AI-3). Every tool result, error and log line goes through Redact; every tool argument goes through
// ScreenInput. The patterns are deliberately wide: a false positive hides a harmless word, a false negative shows a secret.

const redacted = "[redacted]"

var (
	// A PEM block (a private key, a certificate with its key, a token file pasted by mistake). An unterminated block is cut at the end.
	pemRe = regexp.MustCompile(`(?s)-----BEGIN [A-Z0-9 ]+-----.*?(?:-----END [A-Z0-9 ]+-----|\z)`)
	// A WireGuard key: 32 bytes in base64, 44 characters ending in '='. A public key has the same shape and is caught too: that
	// is accepted, because a public key in a config text is refused by ScreenInput and redacted in output.
	wgRe = regexp.MustCompile(`[A-Za-z0-9+/]{43}=`)
	// The bearer header value.
	bearerRe = regexp.MustCompile(`(?i)Bearer[ \t]+[A-Za-z0-9._~+/=-]+`)
	// A dmzd API token (internal/api/auth.go: "dmzt_" and the base64url of 32 random bytes).
	dmztRe = regexp.MustCompile(`dmzt_[A-Za-z0-9_-]{20,}`)
	// A value after a secret-looking key in YAML, JSON or key=value text. The key is a word that contains one of the names; the
	// separator is ':' or '=' on the same line. A structured value ([ or {) is not a scalar secret and is left alone.
	kvRe = regexp.MustCompile(`(?i)[A-Za-z0-9_.-]*(?:password|passwd|secret|key|token|psk|auth_pass)[A-Za-z0-9_.-]*(["']?[ \t]*[:=][ \t]*["']?)([^\s"',}\]\[{][^\s"',}\]]*)`)
)

// pathSuffixes name keys whose value is a path, which is not a secret (R-AI-3: `*_file`).
var pathSuffixes = []string{"_file", "_path"}

// Redact replaces every secret-looking value in s with [redacted]. extra are literal values (the configured tokens) replaced
// wherever they occur.
func Redact(s string, extra ...string) string {
	for _, e := range extra {
		if e != "" {
			s = strings.ReplaceAll(s, e, redacted)
		}
	}
	s = pemRe.ReplaceAllString(s, redacted)
	s = bearerRe.ReplaceAllString(s, "Bearer "+redacted)
	s = dmztRe.ReplaceAllString(s, redacted)
	s = wgRe.ReplaceAllString(s, redacted)
	return redactKV(s)
}

// redactKV replaces the value of each secret-looking key, except keys that name a path.
func redactKV(s string) string {
	idx := kvRe.FindAllStringSubmatchIndex(s, -1)
	if len(idx) == 0 {
		return s
	}
	var b strings.Builder
	last := 0
	for _, m := range idx {
		name := strings.ToLower(s[m[0]:m[2]])
		if isPathKey(name) {
			continue
		}
		b.WriteString(s[last:m[4]])
		b.WriteString(redacted)
		last = m[5]
	}
	b.WriteString(s[last:])
	return b.String()
}

// isPathKey reports whether a key name (the text before the separator, lower-cased) names a path.
func isPathKey(name string) bool {
	name = strings.TrimRight(name, `"' `)
	for _, suf := range pathSuffixes {
		if strings.HasSuffix(name, suf) {
			return true
		}
	}
	return false
}

// ScreenInput refuses an input that holds a secret-looking value. The error names the argument, never the value. A config text with
// an inline password or key is refused: the config names secret files with *_file keys instead.
func ScreenInput(name, s string) error {
	if Redact(s) == s {
		return nil
	}
	return fmt.Errorf("%s holds a secret-looking value (a password, key, token or private block): keep secrets in a *_file path, never in the input", name)
}
