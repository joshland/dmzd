// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// R-CLI-52: the host path (check, takeover, confirm, rollback) as a table of host states. Each row says what the state does to the takeover and what
// is required or ignored; a change that moves a row is a decision, not a refactor.
func TestHostTakeover_RCLI52_StateMatrix(t *testing.T) {
	timer := apply.Result{Stdout: "inactive\n", Code: 3}
	for _, tc := range []struct {
		name      string
		setup     func(e *env)
		wantRC    int // 0 or 1
		mustRun   []string
		mustNot   []string
		wantErr   string // substring of stderr
		wantWasNW string // WAS_NETWORKD in the rollback script ("" = no script expected)
	}{
		{name: "NetworkManager installed and active: disabled, then networkd", wantRC: 0, wantWasNW: "0",
			setup:   func(e *env) { e.run.On(`^systemctl is-active NetworkManager`, apply.Result{Stdout: "active\n"}) },
			mustRun: []string{"systemctl disable --now NetworkManager.service", "systemctl enable --now systemd-networkd.service"}},
		{name: "no NetworkManager (the field box dmzd-0): the disable step is skipped, not failed", wantRC: 0, wantWasNW: "0",
			setup: func(e *env) {
				e.run.On(`^systemctl cat NetworkManager`, apply.Result{Code: 1})
				e.run.On(`^systemctl disable --now NetworkManager`, apply.Result{Code: 1, Stderr: "Unit NetworkManager.service does not exist"})
			},
			mustRun: []string{"systemctl enable --now systemd-networkd.service"}, mustNot: []string{"systemctl disable --now NetworkManager"}},
		{name: "networkd already running: the rollback leaves it running", wantRC: 0, wantWasNW: "1",
			setup: func(e *env) { e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"}) }},
		{name: "disable fails: rollback at once, timer cancelled", wantRC: 1, wantWasNW: "0",
			setup: func(e *env) {
				e.run.On(`^systemctl disable --now NetworkManager`, apply.Result{Code: 1, Stderr: "boom"})
			},
			mustRun: []string{"sh /usr/lib/dmz/takeover-rollback.sh", "systemctl stop dmz-takeover-rollback.timer"},
			mustNot: []string{"systemctl enable --now systemd-networkd.service"}, wantErr: `failed at "disabling NetworkManager"`},
		{name: "networkd start fails: rollback at once, timer cancelled", wantRC: 1, wantWasNW: "0",
			setup: func(e *env) {
				e.run.On(`^systemctl enable --now systemd-networkd.service`, apply.Result{Code: 1, Stderr: "boom"})
			},
			mustRun: []string{"sh /usr/lib/dmz/takeover-rollback.sh", "systemctl stop dmz-takeover-rollback.timer"}, wantErr: `failed at "starting systemd-networkd"`},
		{name: "the rollback itself fails: the operator is told the manual command", wantRC: 1, wantWasNW: "0",
			setup: func(e *env) {
				e.run.On(`^systemctl enable --now systemd-networkd.service`, apply.Result{Code: 1})
				e.run.On(`^sh /usr/lib/dmz/takeover-rollback.sh`, apply.Result{Code: 1, Stderr: "no"})
				e.run.On(`^sh /usr/lib/dmz/takeover-live-restore.sh`, apply.Result{Code: 1, Stderr: "no"})
			}, wantErr: "THE ROLLBACK ALSO FAILED"},
		{name: "a netctl profile is active: refused before anything changes (no timer, no stop)", wantRC: 1,
			setup: func(e *env) {
				e.run.On(`^systemctl list-units .*netctl`, apply.Result{Stdout: "netctl@x.service loaded active\n"})
			},
			mustNot: []string{"systemd-run", "systemctl disable", "systemctl enable"}, wantErr: "netctl"},
		{name: "a required tool is missing: refused before anything changes", wantRC: 1,
			setup:   func(e *env) { e.run.On(`command -v nft`, apply.Result{Code: 1}) },
			mustNot: []string{"systemd-run", "systemctl disable", "systemctl enable"}, wantErr: "nft"},
		{name: "a takeover already waits: refused", wantRC: 1,
			setup: func(e *env) {
				e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
			},
			mustNot: []string{"systemd-run"}, wantErr: "already waiting"},
		{name: "ignored: docker running, port 53 in use, networkd off, machine-id fine", wantRC: 0, wantWasNW: "0",
			setup: func(e *env) {
				e.run.On(`^systemctl is-active docker`, apply.Result{Stdout: "active\n"})
				e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssStub}, apply.Result{Stdout: ssStub}, apply.Result{Stdout: ssStub}, apply.Result{Stdout: ssDnsdist})
			}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatalf("adopt: %s", e.err)
			}
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, timer)
			tc.setup(e)
			e.run.Log = nil
			rc := e.ctl("takeover", "--window", "5")
			if (rc == 0) != (tc.wantRC == 0) {
				t.Fatalf("rc %d, want %d\nout:%s\nerr:%s", rc, tc.wantRC, e.out, e.err)
			}
			log := strings.Join(e.run.Log, "\n")
			for _, m := range tc.mustRun {
				if !strings.Contains(log, m) {
					t.Errorf("did not run %q:\n%s", m, log)
				}
			}
			for _, m := range tc.mustNot {
				if strings.Contains(log, m) {
					t.Errorf("ran %q:\n%s", m, log)
				}
			}
			if tc.wantErr != "" && !strings.Contains(e.err.String(), tc.wantErr) {
				t.Errorf("stderr lacks %q:\n%s", tc.wantErr, e.err)
			}
			if tc.wantWasNW != "" {
				b, err := os.ReadFile(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh"))
				if err != nil || !strings.Contains(string(b), "WAS_NETWORKD="+tc.wantWasNW+"\n") {
					t.Errorf("rollback script (%v):\n%s", err, b)
				}
			}
		})
	}
}

// R-CLI-52: the rollback script restores only what exists and only what was changed.
func TestRollbackScript_RCLI52_RestoresOnlyWhatExists(t *testing.T) {
	s := strings.ReplaceAll(rollbackScript, "%s", "0")
	for _, want := range []string{"if systemctl cat NetworkManager.service", "systemctl unmask NetworkManager.service", `if [ "$WAS_NETWORKD" != 1 ]`, "nft delete table inet dmz"} {
		if !strings.Contains(s, want) {
			t.Errorf("script lacks %q", want)
		}
	}
	if i, j := strings.Index(s, "if systemctl cat"), strings.Index(s, "enable --now NetworkManager"); i < 0 || j < i {
		t.Error("NetworkManager is enabled only inside the 'is installed' guard")
	}
}

// R-CLI-52: confirm keeps a takeover only while systemd-networkd runs; otherwise the timer stays.
func TestConfirm_RCLI52_RefusesWithoutNetworkd(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("confirm"); rc == 0 {
		t.Fatal("confirm must refuse")
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemctl stop dmz-takeover-rollback.timer") {
		t.Error("the timer must stay")
	}
	// without NetworkManager installed confirm still works and says so, and masks nothing
	e2 := newEnv(t)
	e2.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
	e2.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	e2.run.On(`^systemctl cat NetworkManager`, apply.Result{Code: 1})
	if rc := e2.ctl("confirm"); rc != 0 || strings.Contains(strings.Join(e2.run.Log, "\n"), "systemctl mask") || !strings.Contains(e2.out.String(), "not installed") {
		t.Errorf("rc %d\n%s\n%s", rc, e2.out, e2.err)
	}
}

// R-CLI-52: what host check requires (FIX, rc 1), what it only says (info, warn) and what is fine (ok).
func TestCheck_RCLI52_RequiredAndIgnored(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(e *env)
		level string
		what  string
	}{
		{"NetworkManager active", func(e *env) { e.run.On(`^systemctl is-active NetworkManager`, apply.Result{Stdout: "active\n"}) }, "FIX", "NetworkManager"},
		{"NetworkManager enabled", func(e *env) { e.run.On(`^systemctl is-enabled NetworkManager`, apply.Result{Stdout: "enabled\n"}) }, "FIX", "NetworkManager"},
		{"no NetworkManager", func(e *env) { e.run.On(`^systemctl is-enabled NetworkManager`, apply.Result{Stdout: "", Code: 1}) }, "ok", "NetworkManager"},
		{"netctl active", func(e *env) { e.run.On(`^systemctl list-units .*netctl`, apply.Result{Stdout: "netctl@x.service\n"}) }, "FIX", "netctl"},
		{"nft missing", func(e *env) { e.run.On(`command -v nft`, apply.Result{Code: 1}) }, "FIX", "nft"},
		{"kernel updated, not rebooted: no /lib/modules/<release>", func(e *env) { e.run.On(`^uname -r`, apply.Result{Stdout: "6.99.9-arch1-1\n"}) }, "FIX", "kernel modules"},
		{"modules present and loadable", func(e *env) {
			_ = os.MkdirAll(filepath.Join(e.root, "lib/modules/6.99.9-arch1-1"), 0o755)
			e.run.On(`^uname -r`, apply.Result{Stdout: "6.99.9-arch1-1\n"})
		}, "ok", "kernel modules"},
		{"nf_tables cannot be loaded", func(e *env) {
			_ = os.MkdirAll(filepath.Join(e.root, "lib/modules/6.99.9-arch1-1"), 0o755)
			e.run.On(`^uname -r`, apply.Result{Stdout: "6.99.9-arch1-1\n"})
			e.run.On(`^modprobe -n`, apply.Result{Code: 1, Stderr: "modprobe: FATAL: Module nf_tables not found"})
		}, "FIX", "kernel modules"},
		{"nftables kernel interface broken", func(e *env) {
			e.run.On(`^nft list tables`, apply.Result{Code: 1, Stderr: "netlink: Error: cache initialization failed: Invalid argument"})
		}, "FIX", "nftables kernel"},
		{"nft needs root (not checked)", func(e *env) {
			e.run.On(`^nft list tables`, apply.Result{Code: 1, Stderr: "Operation not permitted (you must be root)"})
		}, "info", "nftables kernel"},
		{"not a supported family", func(e *env) {
			_ = os.WriteFile(filepath.Join(e.root, "etc/os-release"), []byte("ID=ubuntu\nID_LIKE=debian\n"), 0o644)
		}, "FIX", "operating system"},
		{"networkd off", func(e *env) {
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
		}, "info", "systemd-networkd"},
		{"port 53 in use (no config: dns unknown)", func(e *env) { e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssDnsmasq}) }, "info", "port 53"},
		{"docker active", func(e *env) { e.run.On(`^systemctl is-active docker`, apply.Result{Stdout: "active\n"}) }, "warn", "docker"},
		{"no gateway.yml", func(e *env) {}, "info", "gateway.yml"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			tc.setup(e)
			var got string
			for _, r := range Rows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml")) {
				if r.What == tc.what {
					got = r.Level
				}
			}
			if got != tc.level {
				t.Errorf("%s: level %q, want %q", tc.what, got, tc.level)
			}
		})
	}
}

// R-CLI-52: a file that exists but cannot be read is not "missing": the hint says sudo.
func TestUnreadableHint_RCLI52(t *testing.T) {
	d := t.TempDir()
	f := filepath.Join(d, "gateway.yml")
	if got := unreadableHint(f); !strings.Contains(got, "adopt") {
		t.Errorf("missing file: %q", got)
	}
	_ = os.WriteFile(f, []byte("x"), 0o600)
	if got := unreadableHint(f); !strings.Contains(got, "sudo") {
		t.Errorf("existing file: %q", got)
	}
}

// R-CLI-52 F6 (report-36): a broken nftables kernel interface stops the takeover before anything changes.
func TestTakeover_RCLI52_RefusesWhenNftablesKernelBroken(t *testing.T) {
	e := newEnv(t)
	e.ctl("adopt", "--write")
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^nft list tables`, apply.Result{Code: 1, Stderr: "netlink: Error: cache initialization failed: Invalid argument"})
	e.run.Log = nil
	if rc := e.ctl("takeover"); rc == 0 || !strings.Contains(e.err.String(), "nf_tables") {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	if strings.Contains(strings.Join(e.run.Log, "\n"), "systemd-run") {
		t.Error("nothing may be armed or changed")
	}
}

// R-CLI-52 F7 (report-37): NICs named differently from the config: the takeover names the way forward; --rename-links is the apply's dmz_rename_links.
// (The fake host never reaches the apply's link-name check: the real behaviour is proved on a node.)
func TestTakeover_RCLI52_RenameLinksHint(t *testing.T) {
	out := "These interfaces are not named as configured yet:\n  wan0  (MAC bc:24:11:bb:58:5b)\n"
	if h := renameHint(out, false); !strings.Contains(h, "takeover --rename-links") || !strings.Contains(h, "CONSOLE") || !strings.Contains(h, "reboot") {
		t.Errorf("hint: %q", h)
	}
	if renameHint(out, true) != "" {
		t.Error("with --rename-links the hint is not repeated")
	}
	if renameHint("failed to validate /etc/dmz/nftables.hold", false) != "" {
		t.Error("another failure gets no rename hint")
	}
	if v := applyOptsFor(true).Vars; len(v) != 1 || v[0] != "dmz_rename_links=true" {
		t.Errorf("vars %v", v)
	}
	if len(applyOptsFor(false).Vars) != 0 {
		t.Error("no rename by default: a link drops")
	}
}

// report-86: `host check` warns about a hand-written networkd file named like dmzd's (*-dmz-*), which a rolled-back takeover deletes; dmzd's own files (first
// line the banner) and other names are not named.
func TestCheck_RCLI52_Report86_WarnsAboutAForeignDmzFile(t *testing.T) {
	e := newEnv(t)
	dir := filepath.Join(e.root, "etc/systemd/network")
	_ = os.MkdirAll(dir, 0o755)
	for name, text := range map[string]string{
		"10-dmz-wan.network":       "[Match]\nName=enp1s0\n\n[Network]\nDHCP=ipv4\n", // the Fedora rehearsal's file
		"10-dmz-lan.network":       "# dmzd (lan).\n[Match]\nName=lan0\n",
		"10-fedora-wan.network":    "[Match]\nName=enp2s0\n",
		"05-dmz-link-bond0.netdev": "# dmzd (link bond0).\n[NetDev]\n",
	} {
		_ = os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644)
	}
	var row *Row
	for _, r := range Rows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml")) {
		if r.What == "networkd files" {
			r := r
			row = &r
		}
	}
	if row == nil || row.Level != "warn" || !strings.Contains(row.Detail, "10-dmz-wan.network") {
		t.Fatalf("want a warning naming 10-dmz-wan.network, got %+v", row)
	}
	for _, own := range []string{"10-dmz-lan.network", "10-fedora-wan.network", "bond0"} {
		if strings.Contains(row.Detail, own) {
			t.Errorf("names %s, which is dmzd's own or not *-dmz-*: %s", own, row.Detail)
		}
	}
}
