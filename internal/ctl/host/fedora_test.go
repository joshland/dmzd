// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
)

const fedoraRelease = "NAME=\"Fedora Linux\"\nVERSION_ID=45\nID=fedora\n"

func setOS(e *env, text string) {
	_ = os.WriteFile(filepath.Join(e.root, "etc/os-release"), []byte(text), 0o644)
}

func row(rows []Row, what string) (Row, bool) {
	for _, r := range rows {
		if r.What == what {
			return r, true
		}
	}
	return Row{}, false
}

// R-APPLY-3, R-CLI-52 (Q-FED-1, Q-FED-4): `host check` takes Fedora, names the family, hints with its package manager and names, and says FIX while
// systemd-networkd is not installed (Fedora ships it as a package of its own). Arch has no such row: networkd is part of systemd there.
func TestCheck_RAPPLY3_FedoraRows(t *testing.T) {
	for _, tc := range []struct {
		name          string
		os            string
		setup         func(*env)
		what          string
		level, detail string
	}{
		{"arch os row", "ID=arch\n", nil, "operating system", "ok", "Arch Linux"},
		{"fedora os row", fedoraRelease, nil, "operating system", "ok", "Fedora Linux"},
		{"other os row names the three families", "ID=ubuntu\nID_LIKE=debian\n", nil, "operating system", "FIX", "Arch Linux, Fedora and Debian"},
		{"debian row", "ID=debian\n", nil, "operating system", "ok", "Debian GNU/Linux"},
		{"fedora, networkd installed but not running", fedoraRelease, func(e *env) {
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
		}, "systemd-networkd", "info", "the takeover starts it"},
		{"fedora, networkd not installed", fedoraRelease, func(e *env) {
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
			e.run.On(`^systemctl cat systemd-networkd.service`, apply.Result{Code: 1, Stderr: "No files found"})
		}, "systemd-networkd", "FIX", "dnf install systemd-networkd"},
		{"arch never asks whether networkd is installed", "ID=arch\n", func(e *env) {
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
			e.run.On(`^systemctl cat systemd-networkd.service`, apply.Result{Code: 1})
		}, "systemd-networkd", "info", "the takeover starts it"},
		{"fedora tool hint is dnf and Fedora's name", fedoraRelease, func(e *env) { e.run.On(`command -v ip`, apply.Result{Code: 1}) }, "ip", "FIX", "dnf install iproute)"},
		{"arch tool hint is pacman", "ID=arch\n", func(e *env) { e.run.On(`command -v ip`, apply.Result{Code: 1}) }, "ip", "FIX", "pacman -S iproute2)"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			setOS(e, tc.os)
			if tc.setup != nil {
				tc.setup(e)
			}
			r, ok := row(Rows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml")), tc.what)
			if !ok || r.Level != tc.level || !strings.Contains(r.Detail, tc.detail) {
				t.Errorf("%s: %+v, want %s containing %q", tc.what, r, tc.level, tc.detail)
			}
		})
	}
}

// R-CLI-52 (Q-FED-4): on Fedora without systemd-networkd the takeover is not refused for it: it installs the package with dnf after the dead-man timer is
// armed and before NetworkManager is touched, and the rollback script stops the sockets that would start networkd again. On Arch nothing is installed and
// the script is the one it was.
func TestTakeover_RCLI52_InstallsNetworkdOnFedora(t *testing.T) {
	for _, tc := range []struct {
		name, os string
		missing  bool
		install  bool
		sockets  bool
	}{
		{"fedora without networkd", fedoraRelease, true, true, true},
		{"fedora with networkd", fedoraRelease, false, false, true},
		{"arch", "ID=arch\n", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			setOS(e, tc.os)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatalf("adopt: %s", e.err)
			}
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
			if tc.missing {
				e.run.On(`^systemctl cat systemd-networkd.service`, apply.Result{Code: 1, Stderr: "No files found"})
			}
			if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
				t.Fatalf("takeover: rc %d\n%s\n%s", rc, e.out, e.err)
			}
			log := strings.Join(e.run.Log, "\n")
			arm := strings.Index(log, "systemd-run --unit=dmz-takeover-rollback")
			inst := strings.Index(log, "dnf -y install systemd-networkd")
			off := strings.Index(log, "systemctl disable --now NetworkManager.service")
			on := strings.Index(log, "systemctl enable --now systemd-networkd.service")
			if tc.install && !(arm >= 0 && arm < inst && inst < off && off < on) {
				t.Errorf("timer, install, NetworkManager off, networkd on:\n%s", log)
			}
			if !tc.install && strings.Contains(log, "dnf ") {
				t.Errorf("nothing to install:\n%s", log)
			}
			b, err := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh"))
			if err != nil {
				t.Fatal(err)
			}
			if got := strings.Contains(string(b), "systemd-networkd-varlink.socket"); got != tc.sockets {
				t.Errorf("rollback script stops the extra networkd sockets: %v, want %v", got, tc.sockets)
			}
		})
	}
}

// R-CLI-52 F2 (Q-FED-4): a failed install is a failed step: the takeover rolls back at once, and nothing was stopped before it.
func TestTakeover_RCLI52_FailedNetworkdInstallRollsBack(t *testing.T) {
	e := newEnv(t)
	setOS(e, fedoraRelease)
	e.ctl("adopt", "--write")
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl cat systemd-networkd.service`, apply.Result{Code: 1})
	e.run.On(`^dnf -y install systemd-networkd`, apply.Result{Code: 1, Stderr: "no mirror"})
	if rc := e.ctl("takeover"); rc == 0 {
		t.Fatal("a failed install must fail the takeover")
	}
	log := strings.Join(e.run.Log, "\n")
	if strings.Contains(log, "systemctl disable --now NetworkManager") || !strings.Contains(log, "sh /usr/lib/dmz/takeover-rollback.sh") {
		t.Errorf("NetworkManager untouched, rollback run:\n%s", log)
	}
}

// R-APPLY-3: the rollback script of a nil family (Arch) is byte-identical to the one the takeover wrote before the table existed.
func TestRollbackScript_RAPPLY3_ArchUnchanged(t *testing.T) {
	if a, b := assembleRollbackScript("0", "", "x\n"), assembleRollbackScriptFor(distro.Arch, "0", "", "x\n"); a != b {
		t.Errorf("Arch script differs from the default")
	}
	if f := assembleRollbackScriptFor(distro.Fedora, "0", "", "x\n"); !strings.Contains(f, "systemctl disable --now systemd-networkd.service systemd-networkd.socket systemd-networkd-varlink.socket systemd-networkd-varlink-metrics.socket systemd-networkd-resolve-hook.socket") {
		t.Errorf("Fedora script lacks the sockets:\n%s", f)
	}
}
