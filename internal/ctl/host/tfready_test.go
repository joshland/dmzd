// SPDX-License-Identifier: GPL-2.0-only

package host

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
)

func writeCert(t *testing.T, root string) {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dmzd"}, NotAfter: time.Now().Add(time.Hour)}, &x509.Certificate{SerialNumber: big.NewInt(1)}, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(root, "etc/dmz/api.crt")
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	_ = os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644)
}

// tfEnv is a box that is Terraform-ready; each case breaks one thing.
func tfEnv(t *testing.T) *env {
	t.Helper()
	e := newEnv(t)
	if rc := e.ctl("adopt", "--write"); rc != 0 {
		t.Fatal(e.err)
	}
	p := filepath.Join(e.root, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(p)
	_ = os.WriteFile(p, []byte(strings.Replace(string(b), "lan_to_local: [ssh,", "lan_to_local: [api, ssh,", 1)), 0o644)
	writeCert(t, e.root)
	_ = os.WriteFile(filepath.Join(e.root, "etc/dmz/api-tokens.json"), []byte(`[{"id":"1","name":"terraform","scope":"apply","hash":"ab","created":"2026-10-30T12:00:00Z"}]`), 0o600)
	e.run.On(`^systemctl is-active dmzd.service`, apply.Result{Stdout: "active\n"})
	e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "inactive\n", Code: 3})
	e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "active\n"})
	_ = os.MkdirAll(filepath.Join(e.root, "var/lib/dmz"), 0o755)
	_ = os.WriteFile(filepath.Join(e.root, "var/lib/dmz/takeover-status.json"), []byte(`{"state":"confirmed"}`), 0o644)
	old := dial
	dial = func(string, time.Duration) error { return nil }
	t.Cleanup(func() { dial = old })
	return e
}

func rowMap(e *env, from string) map[string]Row {
	rows := TFRows(newCtx(e), filepath.Join(e.root, "etc/dmz/gateway.yml"), from)
	m := map[string]Row{}
	for _, r := range rows {
		m[r.What] = r
	}
	return m
}

func TestTFReady_RCLI62_AllOK(t *testing.T) {
	e := tfEnv(t)
	if rc := e.ctl("check", "--tf-ready", "--from", "192.168.1.50"); rc != 0 {
		t.Fatalf("rc %d\n%s%s", rc, e.out, e.err)
	}
	for _, w := range []string{"management address", "api rule", "listener", "certificate fingerprint", "SHA-256 ", "apply token", "takeover confirmed", "Terraform-ready"} {
		if !strings.Contains(e.out.String(), w) {
			t.Errorf("output lacks %q:\n%s", w, e.out)
		}
	}
	if strings.Contains(e.out.String(), "FIX") {
		t.Errorf("nothing to fix:\n%s", e.out)
	}
}

// Each row fails on its own, with the fixing command, and the exit status is 1.
func TestTFReady_RCLI62_EachRowFailsAlone(t *testing.T) {
	for _, tc := range []struct {
		name, from, row, fixHas string
		break_                  func(e *env)
	}{
		{"no api service in lan_to_local", "", "api rule", "firewall.lan_to_local", func(e *env) {
			p := filepath.Join(e.root, "etc/dmz/gateway.yml")
			b, _ := os.ReadFile(p)
			_ = os.WriteFile(p, []byte(strings.Replace(string(b), "[api, ssh,", "[ssh,", 1)), 0o644)
		}},
		{"the workstation is outside the LAN rules", "198.51.100.7", "management address", "remote_networks", func(e *env) {}},
		{"from is not an address", "banana", "management address", "neither an address nor a CIDR", func(e *env) {}},
		{"listener does not answer", "", "listener", "--listen 192.168.1.1:8443", func(e *env) {
			dial = func(string, time.Duration) error { return errors.New("refused") }
		}},
		{"no certificate", "", "certificate fingerprint", "dmzd serve --listen", func(e *env) { _ = os.Remove(filepath.Join(e.root, "etc/dmz/api.crt")) }},
		{"only a read token", "", "apply token", "dmzd token create", func(e *env) {
			_ = os.WriteFile(filepath.Join(e.root, "etc/dmz/api-tokens.json"), []byte(`[{"id":"1","name":"x","scope":"read","hash":"ab"}]`), 0o600)
		}},
		{"no token file", "", "apply token", "dmzd token create", func(e *env) { _ = os.Remove(filepath.Join(e.root, "etc/dmz/api-tokens.json")) }},
		{"dmzd not running", "", "dmzd", "systemctl enable --now dmzd", func(e *env) {
			e.run.On(`^systemctl is-active dmzd.service`, apply.Result{Stdout: "inactive\n", Code: 3})
		}},
		{"takeover waits for its confirm", "", "takeover confirmed", "dmzctl host confirm", func(e *env) {
			e.run.On(`^systemctl is-active dmz-takeover-rollback.timer`, apply.Result{Stdout: "active\n"})
		}},
		{"networkd not running (not taken over)", "", "takeover confirmed", "dmzctl host takeover", func(e *env) {
			e.run.On(`^systemctl is-active systemd-networkd`, apply.Result{Stdout: "inactive\n", Code: 3})
		}},
		{"networkd running but no takeover ever ran (report-51)", "", "takeover confirmed", "dmzctl host takeover", func(e *env) {
			_ = os.Remove(filepath.Join(e.root, "var/lib/dmz/takeover-status.json"))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tfEnv(t)
			tc.break_(e)
			args := []string{"check", "--tf-ready"}
			if tc.from != "" {
				args = append(args, "--from", tc.from)
			}
			rc := e.ctl(args...)
			m := rowMap(e, tc.from)
			fixes := 0
			for name, r := range m {
				if r.Level == "FIX" {
					fixes++
					if name != tc.row {
						t.Errorf("row %q failed too: %s", name, r.Detail)
					}
				}
			}
			if r := m[tc.row]; r.Level != "FIX" || !strings.Contains(r.Detail, tc.fixHas) {
				t.Errorf("row %q: %+v, want FIX naming %q", tc.row, r, tc.fixHas)
			}
			if rc != 1 || fixes != 1 || !strings.Contains(e.out.String(), "1 item(s) to fix") {
				t.Errorf("rc %d, %d fixes\n%s", rc, fixes, e.out)
			}
		})
	}
}

func TestTFReady_RCLI62_NoConfigIsOneFix(t *testing.T) {
	e := newEnv(t)
	e.run.On(`^systemctl is-active`, apply.Result{Stdout: "inactive\n", Code: 3})
	if rc := e.ctl("check", "--tf-ready"); rc != 1 || !strings.Contains(e.out.String(), "gateway.yml") {
		t.Errorf("rc %d\n%s", rc, e.out)
	}
}

func TestTFReady_RCLI62_PairNeedsTheHALink(t *testing.T) {
	for _, tc := range []struct {
		name, ip string
		ok       bool
	}{
		{"up", `[{"ifname":"ha0","operstate":"UP","flags":["UP","LOWER_UP"]}]`, true},
		{"down", `[{"ifname":"ha0","operstate":"DOWN","flags":["NO-CARRIER"]}]`, false},
		{"unknown with carrier", `[{"ifname":"ha0","operstate":"UNKNOWN","flags":["LOWER_UP"]}]`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := tfEnv(t)
			e.run.On(`^ip -j link show dev ha0`, apply.Result{Stdout: tc.ip})
			rows := tfRuntimeRows(newCtx(e), &model.Model{Ha: &model.Ha{Link: model.Link{Name: "ha0"}}}, "192.168.1.1:8443")
			last := rows[len(rows)-1]
			if last.What != "HA link" || (last.Level == "OK") != tc.ok {
				t.Errorf("%+v", last)
			}
		})
	}
	e := tfEnv(t)
	if r := tfRuntimeRows(newCtx(e), &model.Model{}, "192.168.1.1:8443"); r[len(r)-1].What == "HA link" {
		t.Error("a standalone box has no HA link row")
	}
}

func TestTFReady_RCLI62_ReadOnlyAndNoProbing(t *testing.T) {
	e := tfEnv(t)
	e.run.Log = nil
	e.ctl("check", "--tf-ready", "--from", "192.168.1.0/24")
	for _, l := range e.run.Log {
		for _, bad := range []string{"ping", "curl", "nmap", "systemctl start", "systemctl enable", "systemd-run"} {
			if strings.Contains(l, bad) {
				t.Errorf("ran %q", l)
			}
		}
	}
}
