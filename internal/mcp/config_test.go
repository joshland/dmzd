// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFile(t *testing.T, dir, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil {
		t.Fatal(err)
	}
	return p
}

// R-AI-2: the config is mode 0600 and owned by the user; a missing file is fine; no value is ever in an error.
func TestLoadConfig_RAI2(t *testing.T) {
	dir := t.TempDir()
	const pin = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	cases := []struct {
		name    string
		content string
		mode    os.FileMode
		wantErr string // substring; "" means ok
	}{
		{"mode 0644 refused", `{"socket": ""}`, 0o644, "must be mode 0600"},
		{"mode 0640 refused", `{}`, 0o640, "must be mode 0600"},
		{"mode 0600 ok", `{"socket": "/run/dmz/api.sock"}`, 0o600, ""},
		{"unknown field refused", `{"token": "x"}`, 0o600, "not valid JSON"},
		{"url without https", `{"url": "http://fw:8443", "cert_sha256": "` + pin + `"}`, 0o600, "https://"},
		{"url without pin", `{"url": "https://fw:8443"}`, 0o600, "cert_sha256"},
		{"url with bad pin", `{"url": "https://fw:8443", "cert_sha256": "abc"}`, 0o600, "cert_sha256"},
		{"url and socket", `{"url": "https://fw:8443", "cert_sha256": "` + pin + `", "socket": "/x"}`, 0o600, "not both"},
		{"url with pin ok", `{"url": "https://fw:8443", "cert_sha256": "` + pin + `", "token_file": "/tmp/t"}`, 0o600, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := writeFile(t, dir, "mcp.json", tc.content, tc.mode)
			_, err := LoadConfig(p)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v, want it to contain %q", err, tc.wantErr)
			}
			if !strings.Contains(err.Error(), p) && !strings.Contains(err.Error(), "cert_sha256") && !strings.Contains(err.Error(), "url") && !strings.Contains(err.Error(), "socket") {
				t.Fatalf("the error does not name the file or the setting: %v", err)
			}
			if strings.Contains(err.Error(), "fw:8443") || strings.Contains(err.Error(), pin) {
				t.Fatalf("the error holds a value: %v", err)
			}
		})
	}
}

// R-AI-2: a missing config is an empty config (the local tools still work); a symlink is refused.
func TestLoadConfig_MissingAndSymlink_RAI2(t *testing.T) {
	dir := t.TempDir()
	c, err := LoadConfig(filepath.Join(dir, "absent.json"))
	if err != nil || c.ApplyEnabled() || c.URL != "" {
		t.Fatalf("missing config: %+v, %v", c, err)
	}
	target := writeFile(t, dir, "real.json", `{}`, 0o600)
	link := filepath.Join(dir, "link.json")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfig(link); err == nil || !strings.Contains(err.Error(), "symlink") {
		t.Fatalf("symlink config: %v", err)
	}
}

// R-AI-1: the apply tools are offered only with allow_apply and an apply token file.
func TestApplyEnabled_RAI1(t *testing.T) {
	cases := []struct {
		name string
		c    *Config
		want bool
	}{
		{"nil", nil, false},
		{"nothing", &Config{}, false},
		{"allow without token", &Config{AllowApply: true}, false},
		{"token without allow", &Config{ApplyTokenFile: "/x"}, false},
		{"both", &Config{AllowApply: true, ApplyTokenFile: "/x"}, true},
	}
	for _, tc := range cases {
		if got := tc.c.ApplyEnabled(); got != tc.want {
			t.Fatalf("%s: ApplyEnabled=%v want %v", tc.name, got, tc.want)
		}
	}
}

// R-AI-2: a token file is read at call time, trimmed, remembered for redaction, and refused unless private.
func TestReadToken_RAI2(t *testing.T) {
	dir := t.TempDir()
	good := writeFile(t, dir, "plan.token", "  dmzt_GOODTOKENVALUE0123456789  \n", 0o600)
	open := writeFile(t, dir, "open.token", "dmzt_OPENTOKEN", 0o644)
	empty := writeFile(t, dir, "empty.token", " \n", 0o600)
	cases := []struct {
		name    string
		path    string
		want    string
		wantErr string
	}{
		{"private ok", good, "dmzt_GOODTOKENVALUE0123456789", ""},
		{"group readable refused", open, "", "must be mode 0600"},
		{"empty refused", empty, "", "is empty"},
		{"not set", "", "", "is not set"},
		{"missing", filepath.Join(dir, "none"), "", "cannot read the token file"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(nil, nil)
			tok, err := s.readToken(tc.path, "token_file")
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error %v, want %q", err, tc.wantErr)
				}
				if strings.Contains(err.Error(), "OPENTOKEN") {
					t.Fatalf("the error holds the token: %v", err)
				}
				return
			}
			if err != nil || tok != tc.want {
				t.Fatalf("token %q, %v; want %q", tok, err, tc.want)
			}
			if !s.seen[tc.want] {
				t.Fatal("the token is not remembered for the redaction filter")
			}
		})
	}
}

// R-AI-2: ~ is expanded in the file names of the config.
func TestExpandHome_RAI2(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	cases := map[string]string{
		"~/.config/dmz/plan.token": filepath.Join(home, ".config/dmz/plan.token"),
		"/etc/dmz/x":               "/etc/dmz/x",
		"relative/x":               "relative/x",
	}
	for in, want := range cases {
		if got := expandHome(in); got != want {
			t.Fatalf("expandHome(%q) = %q want %q", in, got, want)
		}
	}
}

// R-AI-2: the config path comes from DMZ_MCP_CONFIG, never from a token.
func TestDefaultConfigPath_RAI2(t *testing.T) {
	t.Setenv("DMZ_MCP_CONFIG", "/x/mcp.json")
	if p, _ := DefaultConfigPath(); p != "/x/mcp.json" {
		t.Fatalf("path %q", p)
	}
	t.Setenv("DMZ_MCP_CONFIG", "")
	t.Setenv("HOME", "/h")
	if p, _ := DefaultConfigPath(); p != "/h/.config/dmz/mcp.json" {
		t.Fatalf("default path %q", p)
	}
}

func TestLoadConfig_RREMOTE1_Host(t *testing.T) {
	tests := []struct{ name, json, want string }{
		{"host only", `{"host":"plan@fw.example:22","identity":"~/.ssh/id_dmz"}`, ""},
		{"host and url", `{"host":"fw","url":"https://fw:8443","cert_sha256":"` + strings.Repeat("a", 64) + `"}`, "not both"},
		{"host and socket", `{"host":"fw","socket":"/x"}`, "not both"},
		{"bad host", `{"host":"-oProxyCommand=x"}`, "host"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "mcp.json")
			if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			c, err := LoadConfig(p)
			if tc.want == "" {
				if err != nil || c.Host == "" || !NewClientOK(c) {
					t.Fatalf("err %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
}

// NewClientOK reports that a config yields a client.
func NewClientOK(c *Config) bool { return NewClient(c) != nil }
