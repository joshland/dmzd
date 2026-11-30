// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// overlayModel is the HA example as schema 2 with role and an admin section appended (nothing appended: no admin section).
func overlayModel(t *testing.T, role, admin string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-ha-vpn.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Replace(string(b), "role: primary", "role: "+role, 1) + "\nschema_version: 2\n" + admin
	doc, err := config.Parse([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	if errs := validate.Validate(doc); len(errs) > 0 {
		t.Fatalf("invalid: %v", errs)
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func newOverlaySet(dir string, logs *[]string) *OverlayListeners {
	return &OverlayListeners{New: func() *Listener {
		return &Listener{CertFile: filepath.Join(dir, "api.crt"), KeyFile: filepath.Join(dir, "api.key"), Tokens: &Tokens{Path: filepath.Join(dir, "tokens.json")},
			Audit: &Audit{Path: filepath.Join(dir, "audit.log")}, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(`{"ok":true}`)) }),
			Log: func(s string) { *logs = append(*logs, s) }}
	}}
}

// TestOverlayListener_ROVL7_FollowsTheAdminSection: the addresses are this node's own overlay address of each path, port 8443, by role; the set opens
// the addresses it is given, closes the ones no longer given, leaves the --listen address alone and closes everything at the end.
func TestOverlayListener_ROVL7_FollowsTheAdminSection(t *testing.T) {
	base := "admin:\n  enabled: true\n  prefix: fd5a:1c2d:3e4f::/64\n"
	for _, tc := range []struct {
		role, extra string
		want        []string
	}{
		{"primary", "", []string{"[fd5a:1c2d:3e4f::1]:8443"}},
		{"secondary", "", []string{"[fd5a:1c2d:3e4f::2]:8443"}},
		{"primary", "  paths: [lan, ha]\n", []string{"[fd5a:1c2d:3e4f::1]:8443", "[fd5a:1c2d:3e4f::1:1]:8443"}},
	} {
		if got := OverlayListenAddrs(overlayModel(t, tc.role, base+tc.extra)); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s %q: %v, want %v", tc.role, tc.extra, got, tc.want)
		}
	}

	var logs []string
	o := newOverlaySet(t.TempDir(), &logs)
	a, b, c := freePort(t), freePort(t), freePort(t)
	o.Skip = c
	o.Reconcile([]string{a, b, c})
	if got := o.Addrs(); len(got) != 2 || !tlsUp(a) || !tlsUp(b) {
		t.Fatalf("serving %v, want %s and %s (logs %v)", got, a, b, logs)
	}
	if tlsUp(c) {
		t.Error("the --listen address was opened by the overlay set")
	}
	o.Reconcile([]string{b})
	if got := o.Addrs(); !reflect.DeepEqual(got, []string{b}) || tlsUp(a) {
		t.Fatalf("after dropping %s: serving %v", a, got)
	}
	if !strings.Contains(strings.Join(logs, "\n"), "(bearer tokens; admin overlay)") {
		t.Errorf("the log does not name the admin overlay: %v", logs)
	}
	o.Close()
	if len(o.Addrs()) != 0 || tlsUp(b) {
		t.Fatal("not closed")
	}
}

// TestOverlayListener_ROVL7_SameCertTokensAudit: an overlay listener and the LAN listener made from the same files present the same certificate (the peer's pin
// holds for both), refuse a request without a token and with an unknown one (both in the audit log), and take a peer token.
func TestOverlayListener_ROVL7_SameCertTokensAudit(t *testing.T) {
	dir := t.TempDir()
	var logs []string
	o := newOverlaySet(dir, &logs)
	lan := o.New()
	la, oa := freePort(t), freePort(t)
	lan.Reconcile(la)
	defer lan.Close()
	o.Reconcile([]string{oa})
	defer o.Close()
	certOf := func(addr string) [32]byte {
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", addr, &tls.Config{InsecureSkipVerify: true}) // #nosec: the test reads the certificate
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		return sha256.Sum256(c.ConnectionState().PeerCertificates[0].Raw)
	}
	if certOf(la) != certOf(oa) {
		t.Fatal("the overlay listener presents another certificate than the LAN listener")
	}
	secret, _, err := (&Tokens{Path: filepath.Join(dir, "tokens.json")}).Create("peer-node-b", PeerScope)
	if err != nil {
		t.Fatal(err)
	}
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}} // #nosec: test
	for _, tc := range []struct {
		token string
		want  int
	}{{"", 401}, {"dmzt_unknown", 401}, {secret, 200}} {
		req, _ := http.NewRequest("GET", "https://"+oa+"/v1/version", nil)
		if tc.token != "" {
			req.Header.Set("Authorization", "Bearer "+tc.token)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != tc.want {
			t.Errorf("token %q: %d, want %d", tc.token, resp.StatusCode, tc.want)
		}
	}
	audit, _ := os.ReadFile(filepath.Join(dir, "audit.log"))
	if !strings.Contains(string(audit), "/v1/version") || !strings.Contains(string(audit), "unknown token") {
		t.Errorf("the audit log lacks the overlay requests:\n%s", audit)
	}
}

// TestOverlayListener_ROVL7_FollowsTheAppliedDocument: while an apply waits for its confirm, the document in force is the applied one (the file is written only at
// the confirm), so the overlay listener opens inside the window; a rollback puts the file back in force.
func TestOverlayListener_ROVL7_FollowsTheAppliedDocument(t *testing.T) {
	s, cfg := newService(t)
	h := Handler(s)
	onDisk, _ := os.ReadFile(cfg)
	inForce := string(onDisk) + "\n# applied, not yet confirmed\n"
	body, _ := json.Marshal(map[string]any{"document": inForce, "save": true, "window_minutes": 1})
	if code, out := call(t, h, "POST", "/v1/apply", string(body)); code != 200 || out["pending"] == nil {
		t.Fatalf("apply: %d %v", code, out)
	}
	if got, _ := s.LiveDocument(); string(got) != inForce {
		t.Errorf("inside the window the document in force is the file, not the applied one")
	}
	if code, out := call(t, h, "POST", "/v1/rollback", ""); code != 200 {
		t.Fatalf("rollback: %d %v", code, out)
	}
	if got, _ := s.LiveDocument(); string(got) != string(onDisk) {
		t.Errorf("after the rollback the document in force is not the file")
	}
}

// TestOverlayListener_ROVL7_NoneWithoutAdmin: no admin section, or one that is switched off, opens nothing.
func TestOverlayListener_ROVL7_NoneWithoutAdmin(t *testing.T) {
	for _, admin := range []string{"", "admin:\n  enabled: false\n"} {
		if got := OverlayListenAddrs(overlayModel(t, "primary", admin)); len(got) != 0 {
			t.Errorf("%q: %v, want none", admin, got)
		}
	}
	if got := OverlayListenAddrs(nil); got != nil {
		t.Errorf("nil model: %v", got)
	}
}
