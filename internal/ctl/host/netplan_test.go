// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// R-CLI-68 (Q-PKG-9, local KVM bed 2026-12-15): the netplan step and its rollback, run with shims on a scratch tree. Cases: a Debian cloud image (netplan
// YAML, its generated files, cloud-init), a box without either (nothing happens, nothing printed), and a second run (cloud-init's file is not rewritten).
func TestNetplan_RCLI68_MovedAsideAndBack(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh")
	}
	for _, tc := range []struct {
		name      string
		netplan   bool // /etc/netplan/50-cloud-init.yaml and the files it generated
		cloudInit bool // /etc/cloud/cloud.cfg.d exists
	}{
		{"cloud image with netplan and cloud-init", true, true},
		{"netplan without cloud-init", true, false},
		{"neither", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			bin, logf := filepath.Join(dir, "bin"), filepath.Join(dir, "calls.log")
			at := func(p string) string { return filepath.Join(dir, p) }
			for _, d := range []string{"bin", "etc/netplan", "run/udev/rules.d", "run/systemd/network", "var/lib/dmz"} {
				if err := os.MkdirAll(at(d), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			for _, cmd := range []string{"udevadm", "netplan"} {
				if err := os.WriteFile(filepath.Join(bin, cmd), []byte("#!/bin/sh\necho \""+cmd+" $*\" >> "+logf+"\nexit 0\n"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			const yaml = "network:\n  version: 2\n  ethernets:\n    ens3:\n      dhcp4: true\n      set-name: ens3\n"
			if tc.netplan {
				for f, c := range map[string]string{"etc/netplan/50-cloud-init.yaml": yaml, "run/udev/rules.d/99-netplan-ens3.rules": `NAME="ens3"`,
					"run/systemd/network/10-netplan-ens3.network": "[Match]\n", "run/systemd/network/10-netplan-ens3.link": "[Link]\nName=ens3\n"} {
					if err := os.WriteFile(at(f), []byte(c), 0o600); err != nil {
						t.Fatal(err)
					}
				}
			}
			if tc.cloudInit {
				if err := os.MkdirAll(at("etc/cloud/cloud.cfg.d"), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			run := func(script string) string {
				for _, p := range []string{"/var/lib/dmz/", "/etc/", "/run/"} {
					script = strings.ReplaceAll(script, p, at(p[1:])+"/")
				}
				cmd := exec.Command(sh, "-c", script)
				cmd.Env = append(os.Environ(), "PATH="+bin+":"+os.Getenv("PATH"))
				out, err := cmd.CombinedOutput()
				if err != nil {
					t.Fatalf("script: %v\n%s", err, out)
				}
				return string(out)
			}
			exists := func(p string) bool { _, err := os.Stat(at(p)); return err == nil }
			out := run(suppressNetplan)
			cfg := "etc/cloud/cloud.cfg.d/99-dmz-network.cfg"
			if exists("etc/netplan/50-cloud-init.yaml") || exists("run/udev/rules.d/99-netplan-ens3.rules") || exists("run/systemd/network/10-netplan-ens3.link") {
				t.Errorf("netplan is still in place:\n%s", out)
			}
			if tc.netplan != exists("var/lib/dmz/takeover-netplan/50-cloud-init.yaml") {
				t.Errorf("saved copy exists=%v, want %v", !tc.netplan, tc.netplan)
			}
			if b, _ := os.ReadFile(at(cfg)); tc.cloudInit != strings.Contains(string(b), "network: {config: disabled}") {
				t.Errorf("cloud-init network stage off: %q", b)
			}
			if !tc.netplan && !tc.cloudInit && out != "" {
				t.Errorf("a box without netplan printed %q", out)
			}
			if out2 := run(suppressNetplan); out2 != "" {
				t.Errorf("the second run did something: %q", out2)
			}
			run(restoreNetplan)
			if exists(cfg) || exists("var/lib/dmz/takeover-netplan") {
				t.Error("the rollback left dmzd's cloud-init file or the saved directory")
			}
			b, _ := os.ReadFile(logf)
			if b2, _ := os.ReadFile(at("etc/netplan/50-cloud-init.yaml")); tc.netplan && (string(b2) != yaml || !strings.Contains(string(b), "netplan generate")) {
				t.Errorf("the YAML is not back as it was, or netplan did not generate: %q\n%s", b2, b)
			}
			if !tc.netplan && strings.Contains(string(b), "netplan") {
				t.Errorf("netplan ran on a box without it:\n%s", b)
			}
		})
	}
}

// R-CLI-68: the step runs in the takeover after the suppression and before the apply, and the rollback script puts netplan back before networkd reloads.
func TestTakeover_RCLI68_NetplanStepAndRollbackOrder(t *testing.T) {
	e := adopted(t)
	ssAt(e, "", ssDnsdist)
	e.run.Log = nil
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
	}
	if n := len(e.run.Ran("99-dmz-network.cfg")); n != 1 {
		t.Errorf("the netplan step ran %d times, want 1", n)
	}
	script := assembleRollbackScript("1", "", "RC=0\nexit $RC\n")
	i, j, k := strings.Index(script, "rm -f /etc/systemd/network/*-dmz-*"), strings.Index(script, "netplan generate"), strings.Index(script, "networkctl reload")
	if i < 0 || j < i || k < j {
		t.Errorf("netplan comes back after dmzd's files go and before networkd reloads (%d %d %d)", i, j, k)
	}
}
