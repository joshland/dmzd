// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// haConfig is the HA example of the repository with its MACs set to those of the fake box (twoNics): the WAN is enp1s0, the first LAN enp2s0.
func haConfig(t *testing.T, e *env, mutate func(string) string) string {
	t.Helper()
	b, err := os.ReadFile("../../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	s := strings.NewReplacer("aa:bb:cc:dd:ee:01", "aa:bb:cc:00:00:01", "aa:bb:cc:dd:ee:02", "aa:bb:cc:00:00:02").Replace(string(b))
	if mutate != nil {
		s = mutate(s)
	}
	p := filepath.Join(e.root, "etc/dmz/gateway.yml")
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o640); err != nil {
		t.Fatal(err)
	}
	return p
}

func putSecret(t *testing.T, e *env, path string) {
	t.Helper()
	p := filepath.Join(e.root, path)
	_ = os.MkdirAll(filepath.Dir(p), 0o700)
	body := strings.Repeat("k", 48) + "\n"
	if strings.HasSuffix(path, "vrrp.secret") {
		body = "abc12345\n" // the VRRP password is at most 8 characters
	}
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// R-CLI-52 F1 (field incident 2026-11-21): a secret file the apply needs and the config names but that does not exist stops the takeover before it
// changes anything. The row names the file, why, and the command that makes it.
func TestTakeover_RCLI52_RefusesAtF1WhenTheSyncKeyIsMissing(t *testing.T) {
	e := newEnv(t)
	delete(e.vars, "SSH_CONNECTION") // the console: the lock-out row is not under test here
	haConfig(t, e, nil)
	putSecret(t, e, "etc/dmz/ha/vrrp.secret")
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.Log = nil
	if rc := e.ctl("takeover"); rc == 0 {
		t.Fatalf("must refuse:\n%s", e.out)
	}
	msg := e.err.String()
	for _, want := range []string{"nothing was changed", "/etc/dmz/ha/sync.key", "dmzctl bootstrap"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	for _, l := range e.run.Log {
		for _, bad := range []string{"systemd-run", "systemctl disable", "systemctl enable", "systemctl start", "systemctl stop"} {
			if strings.Contains(l, bad) {
				t.Errorf("F1 changed something: %s", l)
			}
		}
	}
	if _, err := os.Stat(filepath.Join(e.root, "usr/lib/dmz/takeover-rollback.sh")); err == nil {
		t.Error("no rollback script is written when F1 refuses")
	}
	// with both files present the same config passes F1
	putSecret(t, e, "etc/dmz/ha/sync.key")
	e.run.Log = nil
	e.ctl("takeover") // the fake host cannot run `wg genkey`, so the apply may still fail: F1 is what is under test
	if strings.Contains(e.err.String(), "nothing was changed") || len(e.run.Ran("systemd-run")) == 0 {
		t.Fatalf("with the secrets present F1 passes and the timer is armed:\n%s\n%s", e.err, strings.Join(e.run.Log, "\n"))
	}
}

func TestCheck_RCLI52_SecretRows(t *testing.T) {
	for _, tc := range []struct {
		name      string
		files     []string
		what      string // the row expected; "" = none of the secret rows
		level     string
		detailHas string
	}{
		{name: "sync key missing", files: []string{"etc/dmz/ha/vrrp.secret"}, what: "secret /etc/dmz/ha/sync.key", level: "FIX", detailHas: "dmzctl secret generate /etc/dmz/ha/sync.key"},
		{name: "vrrp secret missing", files: []string{"etc/dmz/ha/sync.key"}, what: "secret /etc/dmz/ha/vrrp.secret", level: "FIX", detailHas: "dmzctl bootstrap"},
		{name: "both present", files: []string{"etc/dmz/ha/sync.key", "etc/dmz/ha/vrrp.secret"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			delete(e.vars, "SSH_CONNECTION")
			p := haConfig(t, e, nil)
			for _, f := range tc.files {
				putSecret(t, e, f)
			}
			rows := Rows(newCtx(e), p)
			if tc.what == "" {
				for _, r := range rows {
					if strings.HasPrefix(r.What, "secret ") {
						t.Errorf("unexpected row %+v", r)
					}
				}
				return
			}
			r, ok := rowOf(rows, tc.what)
			if !ok || r.Level != tc.level || !strings.Contains(r.Detail, tc.detailHas) {
				t.Errorf("row %+v (found %v), want level %s detail containing %q", r, ok, tc.level, tc.detailHas)
			}
		})
	}
}

// R-CLI-52 F1, R-WEB-37: a secret the apply does not read may be supplied later: a warn, never a FIX.
func TestCheck_RCLI52_OtherSecretsAreOnlyWarned(t *testing.T) {
	e := newEnv(t)
	delete(e.vars, "SSH_CONNECTION")
	p := haConfig(t, e, func(s string) string {
		return strings.Replace(s, "admin:", "admin:", 1) + "\nadmin:\n  peer:\n    api_token_file: /etc/dmz/peer/api.token\n"
	})
	putSecret(t, e, "etc/dmz/ha/vrrp.secret")
	putSecret(t, e, "etc/dmz/ha/sync.key")
	rows := Rows(newCtx(e), p)
	for _, r := range rows {
		if strings.HasPrefix(r.What, "secret ") && r.Level == "FIX" {
			t.Errorf("a FIX for a secret that may come later: %+v", r)
		}
	}
}

// R-CLI-52 F1 (field incident 2026-11-21): the admin's ssh session must survive the takeover. SSH_CONNECTION names the local address; the interface that
// carries it is matched against the config.
func TestCheck_RCLI52_LockOutRow(t *testing.T) {
	const wan = "203.0.113.2" // enp1s0, aa:bb:cc:00:00:01 in twoNics
	for _, tc := range []struct {
		name, ssh string
		mutate    func(string) string
		level     string // of the row "lock-out"; "" = no row
		detail    string
	}{
		{name: "ssh on the WAN, wan_to_local lacks ssh: FIX", ssh: wan, level: "FIX", detail: "wan_to_local"},
		{name: "ssh on the WAN, wan_to_local has ssh, hold_ssh lan: FIX (the hold cuts the session)", ssh: wan, level: "FIX", detail: "firewall.hold_ssh: all",
			mutate: func(s string) string {
				return strings.Replace(s, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]", 1)
			}},
		{name: "ssh on the WAN, hold_ssh: all, wan_to_local has ssh: nothing to say", ssh: wan, level: "",
			mutate: func(s string) string {
				return strings.Replace(s, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]\n  hold_ssh: all", 1)
			}},
		{name: "ssh on a LAN: fine", ssh: "10.10.0.1", level: ""},
		{name: "ssh on a LAN, hold_ssh none: FIX", ssh: "10.10.0.1", level: "FIX", detail: "none",
			mutate: func(s string) string {
				return strings.Replace(s, "wan_to_local: [icmp]", "wan_to_local: [icmp]\n  hold_ssh: none", 1)
			}},
		{name: "ssh on an interface the config does not mention: FIX", ssh: "192.0.2.77", level: "FIX", detail: "no zone"},
		{name: "console (no SSH_CONNECTION): no row", ssh: "", level: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			delete(e.vars, "SSH_CONNECTION")
			if tc.ssh != "" {
				e.vars["SSH_CONNECTION"] = "10.0.0.9 5555 " + tc.ssh + " 22"
			}
			addrs := strings.Replace(twoNics, `"addr_info":[]},`, `"addr_info":[{"family":"inet","local":"10.10.0.1","prefixlen":24}]},`, 1)
			addrs = strings.Replace(addrs, `{"ifname":"docker0"`, `{"ifname":"enp9s0","link_type":"ether","address":"aa:bb:cc:00:00:09","operstate":"UP","addr_info":[{"family":"inet","local":"192.0.2.77","prefixlen":24}]},{"ifname":"docker0"`, 1)
			e.run.On(`^ip -j addr show`, apply.Result{Stdout: addrs})
			p := haConfig(t, e, tc.mutate)
			putSecret(t, e, "etc/dmz/ha/vrrp.secret")
			putSecret(t, e, "etc/dmz/ha/sync.key")
			r, ok := rowOf(Rows(newCtx(e), p), "lock-out")
			if tc.level == "" {
				if ok {
					t.Errorf("unexpected row %+v", r)
				}
				return
			}
			if !ok || r.Level != tc.level || !strings.Contains(r.Detail, tc.detail) {
				t.Errorf("row %+v (found %v), want %s containing %q", r, ok, tc.level, tc.detail)
			}
			if tc.level == "FIX" && !strings.Contains(r.Detail, "console") {
				t.Errorf("a FIX names the way out (console): %s", r.Detail)
			}
		})
	}
}

// the FIX of the lock-out refuses the takeover at F1 and changes nothing.
func TestTakeover_RCLI52_RefusesALockOut(t *testing.T) {
	e := newEnv(t) // SSH_CONNECTION: local address 203.0.113.2, the WAN
	haConfig(t, e, nil)
	putSecret(t, e, "etc/dmz/ha/vrrp.secret")
	putSecret(t, e, "etc/dmz/ha/sync.key")
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.Log = nil
	if rc := e.ctl("takeover"); rc == 0 || !strings.Contains(e.err.String(), "lock-out") || !strings.Contains(e.err.String(), "nothing was changed") {
		t.Fatalf("rc %d\n%s", rc, e.err)
	}
	for _, l := range e.run.Log {
		if strings.Contains(l, "systemd-run") || strings.Contains(l, "systemctl disable") {
			t.Errorf("changed something: %s", l)
		}
	}
}
