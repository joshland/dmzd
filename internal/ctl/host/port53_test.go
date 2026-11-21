// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// Real `ss -H -lunpt 'sport = :53'` lines.
const (
	ssDnsdist = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsdist\",pid=431,fd=7))\ntcp LISTEN 0 1000 0.0.0.0:53 0.0.0.0:* users:((\"dnsdist\",pid=431,fd=8))\n"
	ssStub    = "udp UNCONN 0 0 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=13))\nudp UNCONN 0 0 127.0.0.54:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=11))\n" +
		"tcp LISTEN 0 4096 127.0.0.53%lo:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=14))\ntcp LISTEN 0 4096 127.0.0.54:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=12))\n"
	ssDnsmasq  = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=4))\ntcp LISTEN 0 32 0.0.0.0:53 0.0.0.0:* users:((\"dnsmasq\",pid=812,fd=5))\n"
	ssUnbound  = "udp UNCONN 0 0 [::]:53 [::]:* users:((\"unbound\",pid=900,fd=3))\n"
	ssResolved = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"systemd-resolve\",pid=612,fd=13))\n"
	ssSshd     = "tcp LISTEN 0 128 0.0.0.0:53 0.0.0.0:* users:((\"sshd\",pid=77,fd=3))\n"
	ssNoOwner  = "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:*\n"
)

func TestClassifyPort53_RCLI67(t *testing.T) {
	for _, tc := range []struct {
		name, ss, level, has string
		served               bool
	}{
		{"empty", "", "ok", "free", false},
		{"garbage", "this is not ss output\nLISTEN 1 2 3\n", "ok", "free", false},
		{"dnsdist only", ssDnsdist, "ok", "already serves", true},
		{"resolved stub, both families", ssStub, "ok", "R-APPLY-39", false},
		{"dnsmasq", ssDnsmasq, "warn", "dnsmasq (pid 812)", false},
		{"unbound on ipv6", ssUnbound, "warn", "unbound (pid 900) on ::", false},
		{"sshd on 53 is never stopped", ssSshd, "FIX", "never stops", false},
		{"resolved on 0.0.0.0 is not the stub", ssResolved, "warn", "systemd-resolve (pid 612)", false},
		{"dnsdist plus a foreign one", ssDnsdist + ssDnsmasq, "warn", "dnsmasq", false},
		{"dnsdist plus the stub", ssDnsdist + ssStub, "ok", "already serves", true},
		{"owner unknown (not root)", ssNoOwner, "info", "run with sudo", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			level, detail, served := ClassifyPort53(ParseListeners(tc.ss), nil)
			if level != tc.level || served != tc.served || !strings.Contains(detail, tc.has) {
				t.Errorf("got %s %v %q, want %s %v containing %q", level, served, detail, tc.level, tc.served, tc.has)
			}
		})
	}
	if ls := ParseListeners(ssDnsdist); len(ls) != 1 || ls[0].Pid != 431 {
		t.Errorf("tcp and udp of one process are one listener: %v", ls)
	}
}

func rowOf(rows []Row, what string) (Row, bool) {
	for _, r := range rows {
		if r.What == what {
			return r, true
		}
	}
	return Row{}, false
}

// dnsOff rewrites the adopted config so its LAN has dns disabled.
func dnsOff(t *testing.T, e *env) {
	t.Helper()
	p := filepath.Join(e.root, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(p)
	s := strings.Replace(string(b), "\nlan:\n", "\nlan:\n  dns: {enabled: false}\n", 1)
	if s == string(b) {
		t.Fatalf("no lan block in the draft:\n%s", b)
	}
	_ = os.WriteFile(p, []byte(s), 0o644)
}

func TestCheck_RCLI67_Port53Rows(t *testing.T) {
	for _, tc := range []struct {
		name, ss         string
		dnsOff, noConfig bool
		level, has       string
	}{
		{"dns on, free", "", false, false, "ok", "free"},
		{"dns on, dnsdist", ssDnsdist, false, false, "ok", "already serves"},
		{"dns on, resolved stub", ssStub, false, false, "ok", "frees it"},
		{"dns on, dnsmasq", ssDnsmasq, false, false, "warn", "will stop it"},
		{"dns on, unbound", ssUnbound, false, false, "warn", "unbound"},
		{"dns on, resolved on 0.0.0.0", ssResolved, false, false, "warn", "0.0.0.0:53"},
		{"dns on, sshd holds it", ssSshd, false, false, "FIX", "never stops"},
		{"dns off, dnsmasq stays info", ssDnsmasq, true, false, "info", "in use"},
		{"dns off, free", "", true, false, "ok", "free"},
		{"config unreadable: info, and says so", ssDnsmasq, false, true, "info", "dns check was skipped"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatalf("adopt: %s", e.err)
			}
			if tc.dnsOff {
				dnsOff(t, e)
			}
			if tc.noConfig {
				_ = os.Remove(filepath.Join(e.root, "etc/dmz/gateway.yml"))
			}
			e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: tc.ss})
			r, ok := rowOf(Rows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml")), "port 53")
			if !ok || r.Level != tc.level || !strings.Contains(r.Detail, tc.has) {
				t.Errorf("row %+v, want %s containing %q", r, tc.level, tc.has)
			}
		})
	}
}

func TestTakeover_RCLI67_PassesWithDnsdistStubOrNone(t *testing.T) {
	for _, tc := range []struct{ name, before string }{{"dnsdist already", ssDnsdist}, {"resolved stub", ssStub}, {"nothing", ""}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatalf("adopt: %s", e.err)
			}
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
			// the first answer is the preflight, then dnsdist holds the port after the apply
			e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: tc.before}, apply.Result{Stdout: tc.before}, apply.Result{Stdout: tc.before}, apply.Result{Stdout: ssDnsdist})
			e.run.On(`^systemctl is-active systemd-resolved`, apply.Result{Stdout: "active\n"})
			if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
				t.Fatalf("rc %d\n%s\n%s", rc, e.out, e.err)
			}
			if !strings.Contains(e.out.String(), "note: systemd-resolved is still running") {
				t.Errorf("no prominent note about resolved:\n%s", e.out)
			}
		})
	}
}

func TestTakeover_RCLI67_PostApplyCheckFailureRollsBack(t *testing.T) {
	dnsRetryWait, killWait = 0, 0
	for _, tc := range []struct{ name, after string }{{"nobody binds", ""}, {"only the stub", ssStub}, {"a foreign process took it", ssDnsmasq}} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			if rc := e.ctl("adopt", "--write"); rc != 0 {
				t.Fatalf("adopt: %s", e.err)
			}
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
			e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ""}, apply.Result{Stdout: ""}, apply.Result{Stdout: ""}, apply.Result{Stdout: tc.after})
			if rc := e.ctl("takeover", "--window", "5"); rc != 1 {
				t.Fatalf("rc %d, want 1\n%s", rc, e.err)
			}
			log := strings.Join(e.run.Log, "\n")
			for _, w := range []string{"systemctl start dmz-takeover-rollback.service", "systemctl stop dmz-takeover-rollback.timer"} {
				if !strings.Contains(log, w) {
					t.Errorf("did not run %q (F2):\n%s", w, log)
				}
			}
			if !strings.Contains(e.err.String(), `failed at "DNS on port 53"`) || !strings.Contains(e.err.String(), "rolled back") {
				t.Errorf("stderr:\n%s", e.err)
			}
		})
	}
}

func TestTakeover_RCLI67_DnsOffSkipsTheChecks(t *testing.T) {
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatalf("adopt: %s", e.err)
	}
	dnsOff(t, e)
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^ss -H -lunpt sport = :53$`, apply.Result{Stdout: ssDnsmasq})
	if rc := e.ctl("takeover", "--window", "5"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
}
