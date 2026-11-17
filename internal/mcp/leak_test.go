// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"bytes"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// R-AI-2, R-AI-3: a leak test. Every tool runs through the protocol against a dmzd that echoes the bearer token in its error bodies
// and headers; the inputs carry a PEM block, a WireGuard key and a secret file's content. The bytes of every reply and of the log
// are searched for the token, the PEM, the key and the secret content: none may appear.
func TestLeak_RAI2_RAI3(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	planF, applyF := tokenFiles(t, home)
	fake := &fakeDmzd{leak: true}
	url, pin := tlsAPI(t, fake)
	logBuf := &bytes.Buffer{}
	s := New(&Config{URL: url, CertSHA256: pin, TokenFile: planF, ApplyTokenFile: planF, AllowApply: true}, logBuf)

	const canary = "CANARY-SECRET-CONTENT-4242"
	secret := writeFile(t, home, "ha.secret", canary, 0o600)
	pem := "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCPEMBODYXYZ\n-----END PRIVATE KEY-----"
	badText := pem + "\nPrivateKey: " + wgKey + "\nauth_pass: hunter2hunter2\n"
	goodWithSecret := fixture(t) + "\n# " + secret + "\n"
	_ = applyF

	reqs := []struct {
		tool string
		args map[string]any
	}{
		{"dmz_validate", map[string]any{"config": badText}},
		{"dmz_validate", map[string]any{"path": secret}},
		{"dmz_validate", map[string]any{"path": "/etc/dmz/ha/vrrp.secret"}},
		{"dmz_render", map[string]any{"config": badText}},
		{"dmz_render", map[string]any{"config": goodWithSecret}},
		{"dmz_diagram", map[string]any{"config": badText}},
		{"dmz_features", map[string]any{"config": badText}},
		{"dmz_features", map[string]any{"config": goodWithSecret}},
		{"dmz_secrets_check", map[string]any{"config": "auth_pass_file: " + secret + "\nsync_key_file: " + filepath.Join(home, "x.key") + "\n"}},
		{"dmz_secrets_check", map[string]any{"config": badText}},
		{"dmz_status", map[string]any{}},
		{"dmz_get_config", map[string]any{}},
		{"dmz_test", map[string]any{}},
		{"dmz_plan", map[string]any{"config": badText}},
		{"dmz_plan", map[string]any{"config": "# invalid_marker\n"}},
		{"dmz_plan", map[string]any{"config": fixture(t)}},
		{"dmz_apply", map[string]any{"plan_hash": planHash}},
		{"dmz_confirm", map[string]any{"id": "nope"}},
		{"dmz_rollback", map[string]any{}},
	}
	var lines []string
	for i, r := range reqs {
		args, _ := json.Marshal(r.args)
		lines = append(lines, fmt.Sprintf(`{"jsonrpc":"2.0","id":"r%d","method":"tools/call","params":{"name":%q,"arguments":%s}}`, i, r.tool, args))
	}
	lines = append(lines, `{"jsonrpc":"2.0","id":"z","method":"tools/list"}`)
	replies := roundTrip(t, s, lines...)
	all := strings.Join(replies, "\n") + "\n" + logBuf.String()
	if len(replies) != len(lines) {
		t.Fatalf("%d replies for %d requests", len(replies), len(lines))
	}
	forbidden := map[string]string{
		"the plan token":    planTok,
		"the PEM body":      "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCPEMBODYXYZ",
		"the PEM header":    "BEGIN PRIVATE KEY",
		"the WireGuard key": wgKey,
		"the password":      "hunter2hunter2",
		"the secret file":   canary,
	}
	for what, v := range forbidden {
		if strings.Contains(all, v) {
			t.Fatalf("%s leaked into the replies or the log", what)
		}
	}
	// the answers that matter are still there: a refusal names the input, a 401 is still an error
	if !strings.Contains(all, "auth_pass") && !strings.Contains(all, "secret-looking") {
		t.Fatal("a refused input should be reported by name")
	}
	if !strings.Contains(logBuf.String(), "failed") {
		t.Fatal("the log should record the tool failures (redacted)")
	}
}
