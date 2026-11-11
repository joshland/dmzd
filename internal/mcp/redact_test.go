// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"strings"
	"testing"
)

// wgKey is 43 base64 characters and '=': the shape of a WireGuard key (R-AI-2).
const wgKey = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq="

// R-AI-2: Redact replaces every secret-looking value and keeps the rest.
func TestRedact_RAI2(t *testing.T) {
	cases := []struct {
		name  string
		in    string
		extra []string
		want  string
	}{
		{"pem block", "x\n-----BEGIN PRIVATE KEY-----\nMIIEvQ\n-----END PRIVATE KEY-----\ny", nil, "x\n[redacted]\ny"},
		{"pem unterminated", "-----BEGIN RSA PRIVATE KEY-----\nMIIE", nil, "[redacted]"},
		{"wireguard key", "PrivateKey = " + wgKey, nil, "PrivateKey = [redacted]"},
		{"wireguard key bare", "key " + wgKey + " end", nil, "key [redacted] end"},
		{"bearer header", "Authorization: Bearer abc.DEF-123_x", nil, "Authorization: Bearer [redacted]"},
		{"bearer lower", "authorization: bearer zzz", nil, "authorization: Bearer [redacted]"},
		{"dmzd token", "token dmzt_" + strings.Repeat("A", 43) + " end", nil, "token [redacted] end"},
		{"yaml password", "password: hunter2", nil, "password: [redacted]"},
		{"yaml auth_pass", "auth_pass: hunter2", nil, "auth_pass: [redacted]"},
		{"json psk", `{"psk": "abc"}`, nil, `{"psk": "[redacted]"}`},
		{"json secret", `"api_secret": "xyz"`, nil, `"api_secret": "[redacted]"`},
		{"key value", "key=value1", nil, "key=[redacted]"},
		{"camel key", "PrivateKey: abc", nil, "PrivateKey: [redacted]"},
		{"passwd eq", "passwd = s3cret", nil, "passwd = [redacted]"},
		{"token eq", "token=abc123", nil, "token=[redacted]"},
		{"extra verbatim", "the value tok-ABC-9 appears", []string{"tok-ABC-9"}, "the value [redacted] appears"},
		{"extra empty ignored", "plain", []string{""}, "plain"},
		// negatives: paths and structure are not secrets
		{"key_file path", "sync_key_file: /etc/dmz/ha/sync.key", nil, "sync_key_file: /etc/dmz/ha/sync.key"},
		{"auth_pass_file", "auth_pass_file: /etc/dmz/ha/vrrp.secret", nil, "auth_pass_file: /etc/dmz/ha/vrrp.secret"},
		{"password_file quoted", `"password_file": "~/x"`, nil, `"password_file": "~/x"`},
		{"token_file path", "token_file: /home/u/.config/dmz/plan.token", nil, "token_file: /home/u/.config/dmz/plan.token"},
		{"path key", "key_path: /x/y", nil, "key_path: /x/y"},
		{"list value", "secret_files: [a, b]", nil, "secret_files: [a, b]"},
		{"empty quoted value", `password: ""`, nil, `password: ""`},
		{"key on next line", "keys:\n  - a", nil, "keys:\n  - a"},
		{"plain text", "schema_version: 2\nntp: pool.example", nil, "schema_version: 2\nntp: pool.example"},
		{"plain sentence", "the apply hash is 3f9a", nil, "the apply hash is 3f9a"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := Redact(tc.in, tc.extra...); got != tc.want {
				t.Fatalf("Redact(%q)\n got %q\nwant %q", tc.in, got, tc.want)
			}
		})
	}
}

// R-AI-3: ScreenInput refuses a secret-looking input and names the argument, never the value.
func TestScreenInput_RAI3(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		refused bool
	}{
		{"clean config", "schema_version: 2\nfirewall:\n  x: 1\n", false},
		{"file path key", "sync_key_file: /etc/dmz/ha/sync.key\nauth_pass_file: /etc/dmz/ha/vrrp.secret\n", false},
		{"empty password", `password: ""`, false},
		{"inline password", "auth_pass: hunter2hunter2", true},
		{"inline secret json", `{"secret": "abc123"}`, true},
		{"inline psk", "psk=abcdef", true},
		{"pem block", "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----", true},
		{"wireguard key", "PrivateKey: " + wgKey, true},
		{"public key of 44 chars is caught too (accepted)", "public_key: \"" + wgKey + "\"", true},
		{"bearer", "Bearer abc.def", true},
		{"dmzd token", "dmzt_" + strings.Repeat("B", 43), true},
	}
	const value = "hunter2hunter2"
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ScreenInput("config", tc.in)
			if (err != nil) != tc.refused {
				t.Fatalf("ScreenInput refused=%v, want %v (err %v)", err != nil, tc.refused, err)
			}
			if err != nil {
				if !strings.Contains(err.Error(), "config") {
					t.Fatalf("the error does not name the argument: %v", err)
				}
				if strings.Contains(err.Error(), value) || strings.Contains(err.Error(), wgKey) {
					t.Fatalf("the error holds the value: %v", err)
				}
			}
		})
	}
}
