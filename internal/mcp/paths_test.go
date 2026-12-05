// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-AI-3: a `path` argument never reads a secret, a /etc/dmz file other than gateway.yml, a symlink to elsewhere, or anything
// outside the home and the current directory.
func TestReadConfigPath_RAI3(t *testing.T) {
	home := t.TempDir()
	outside := t.TempDir() // neither the home nor the working directory
	t.Setenv("HOME", home)
	const body = "schema_version: 2\n"
	ok := writeFile(t, home, "gateway.yml", body, 0o600)
	secret := writeFile(t, home, "ha.secret", "CANARY-VALUE", 0o600)
	keyFile := writeFile(t, home, "node.KEY", "CANARY-VALUE", 0o600)
	outFile := writeFile(t, outside, "gw.yml", body, 0o600)
	dir := filepath.Join(home, "adir")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	toSecret := filepath.Join(home, "link-secret.yml")
	if err := os.Symlink(secret, toSecret); err != nil {
		t.Fatal(err)
	}
	toOutside := filepath.Join(home, "link-out.yml")
	if err := os.Symlink(outFile, toOutside); err != nil {
		t.Fatal(err)
	}
	toInside := filepath.Join(home, "link-in.yml")
	if err := os.Symlink(ok, toInside); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name    string
		path    string
		wantErr string
		want    string
	}{
		{"home config ok", ok, "", body},
		{"tilde path ok", "~/gateway.yml", "", body},
		{"symlink inside home ok", toInside, "", body},
		{"secret file refused", secret, "secret file", ""},
		{"uppercase key refused", keyFile, "secret file", ""},
		{"token name refused", filepath.Join(home, "plan.token"), "secret file", ""},
		{"etc dmz secret refused", "/etc/dmz/ha/vrrp.secret", "secret file", ""},
		{"etc dmz other refused", "/etc/dmz/other.yml", "under /etc/dmz", ""},
		{"etc dmz main is allowed by name", "/etc/dmz/gateway.yml", "does not exist", ""},
		{"symlink to a secret refused", toSecret, "secret file", ""},
		{"symlink to elsewhere refused", toOutside, "outside your home", ""},
		{"outside refused", outFile, "outside your home", ""},
		{"directory refused", dir, "not a .yml or .yaml file", ""},
		{"missing refused", filepath.Join(home, "none.yml"), "does not exist", ""},
		{"empty refused", "", "empty", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b, _, err := readConfigPath(tc.path)
			if tc.wantErr == "" {
				if err != nil || string(b) != tc.want {
					t.Fatalf("read %q, %v; want %q", b, err, tc.want)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %v, want %q", err, tc.wantErr)
			}
			if strings.Contains(err.Error(), "CANARY") {
				t.Fatalf("the error holds the secret: %v", err)
			}
		})
	}
}

// R-AI-3: the name checks run before the file is looked at, so a secret name is refused even when it does not exist.
func TestLexicalCheck_RAI3(t *testing.T) {
	for _, p := range []string{"/etc/dmz/ha/vrrp.secret", "/home/u/x.KEY", "/home/u/x.token", "/etc/dmz/gateway.yml.bak"} {
		err := lexicalCheck(p)
		if p == "/etc/dmz/gateway.yml.bak" {
			if err == nil {
				t.Fatalf("%s: refused? %v", p, err)
			}
			continue
		}
		if err == nil {
			t.Fatalf("%s: not refused", p)
		}
	}
	if err := lexicalCheck("/etc/dmz/gateway.yml"); err != nil {
		t.Fatalf("gateway.yml refused: %v", err)
	}
}

// R-AI-3: only .yml/.yaml files are read, and never from a credentials directory, even inside the home directory.
func TestLexicalCheck_RAI3_OnlyYAMLAndNoCredentialDirs(t *testing.T) {
	cases := []struct {
		path string
		ok   bool
	}{
		{"/home/u/work/gateway.yml", true},
		{"/home/u/work/node-a.yaml", true},
		{"/home/u/.ssh/id_ed25519", false},
		{"/home/u/.ssh/config.yml", false},
		{"/home/u/.aws/credentials", false},
		{"/home/u/.config/dmz/mcp.yml", false},
		{"/home/u/.config/dmz/mcp.json", false},
		{"/home/u/notes.txt", false},
		{"/home/u/.bashrc", false},
		{"/home/u/work/gateway", false},
	}
	for _, tc := range cases {
		err := lexicalCheck(tc.path)
		if (err == nil) != tc.ok {
			t.Errorf("%s: ok=%v, err=%v", tc.path, tc.ok, err)
		}
	}
}

// TestReadConfigPath_RCFG59_SplitConfigIsTheMergedDocument: a dmzd.yml with its node.yml beside it reads as the one document; /etc/dmz/dmzd.yml is the
// second file under /etc/dmz that a tool may name, node.yml is not.
func TestReadConfigPath_RCFG59_SplitConfigIsTheMergedDocument(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	writeFile(t, home, "node.yml", "hostname: fw-a\n", 0o600)
	p := writeFile(t, home, "dmzd.yml", "firewall: {lan_to_wan: allow}\n", 0o600)
	b, _, err := readConfigPath(p)
	if err != nil || !strings.Contains(string(b), "hostname: fw-a") || !strings.Contains(string(b), "lan_to_wan") {
		t.Errorf("not the merged document: %v\n%s", err, b)
	}
	if err := lexicalCheck(SplitConfig); err != nil {
		t.Errorf("%s refused: %v", SplitConfig, err)
	}
	if err := lexicalCheck("/etc/dmz/node.yml"); err == nil {
		t.Error("/etc/dmz/node.yml is readable by a tool")
	}
}
