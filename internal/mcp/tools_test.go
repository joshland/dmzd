// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture is a valid gateway.yml without key-like values (the reference example gateway-dns.yml).
func fixture(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-dns.yml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// call runs one tools/call and returns the text and the isError flag.
func call(t *testing.T, s *Server, name string, args any) (string, bool) {
	t.Helper()
	b, _ := json.Marshal(args)
	line := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"` + name + `","arguments":` + string(b) + `}}`
	got := roundTrip(t, s, line)
	m := decode(t, got[0])
	if e := m["error"]; e != nil {
		t.Fatalf("%s: protocol error %v", name, e)
	}
	res := m["result"].(map[string]any)
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	return text, res["isError"] == true
}

// R-AI-1, R-AI-4: every tool against a dmzd over a pinned TLS connection and over a unix socket.
func TestTools_RAI1_Transports(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, applyF := tokenFiles(t, dir)
	fake := &fakeDmzd{}
	url, pin := tlsAPI(t, fake)
	sock := unixAPI(t, fake)
	transports := map[string]*Config{
		"tls":    {URL: url, CertSHA256: pin, TokenFile: planF, ApplyTokenFile: applyF, AllowApply: true},
		"socket": {Socket: sock, TokenFile: planF, ApplyTokenFile: applyF, AllowApply: true},
	}
	for name, cfg := range transports {
		t.Run(name, func(t *testing.T) {
			s := New(cfg, nil)
			if text, bad := call(t, s, "dmz_status", map[string]any{}); bad || !strings.Contains(text, "9.9.9") {
				t.Fatalf("status: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_test", map[string]any{}); bad || !strings.Contains(text, `"result": "pass"`) { // R-CLI-47
				t.Fatalf("test: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_test", map[string]any{"checks": []string{"nope"}}); !bad || !strings.Contains(text, "unknown check") {
				t.Fatalf("test with an unknown check: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_get_config", map[string]any{}); bad || !strings.Contains(text, "schema_version") {
				t.Fatalf("get_config: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_plan", map[string]any{"config": fixture(t)}); bad || !strings.Contains(text, planHash) {
				t.Fatalf("plan: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_apply", map[string]any{"plan_hash": planHash}); bad || !strings.Contains(text, pendID) {
				t.Fatalf("apply: %v %q", bad, text)
			}
			if text, bad := call(t, s, "dmz_confirm", map[string]any{}); bad || !strings.Contains(text, "confirmed") {
				t.Fatalf("confirm: %v %q", bad, text)
			}
		})
	}
}

// R-AI-1: apply needs the hash of the last dmz_plan in this session; a stale or foreign hash is refused; a plan is used once.
func TestApplyGating_RAI1(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, applyF := tokenFiles(t, dir)
	fake := &fakeDmzd{}
	url, pin := tlsAPI(t, fake)
	s := New(&Config{URL: url, CertSHA256: pin, TokenFile: planF, ApplyTokenFile: applyF, AllowApply: true}, nil)
	cases := []struct {
		name    string
		prepare func()
		hash    string
		refused string
	}{
		{"no plan yet", func() {}, planHash, "run dmz_plan first"},
		{"a different hash", func() { call(t, s, "dmz_plan", map[string]any{"config": fixture(t)}) }, "WRONG", "plan again"},
		{"the planned hash", func() {}, planHash, ""},
		{"used once", func() {}, planHash, "run dmz_plan first"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.prepare()
			text, bad := call(t, s, "dmz_apply", map[string]any{"plan_hash": tc.hash})
			if tc.refused != "" {
				if !bad || !strings.Contains(text, tc.refused) {
					t.Fatalf("want a refusal with %q: %v %q", tc.refused, bad, text)
				}
				return
			}
			if bad {
				t.Fatalf("apply refused: %q", text)
			}
		})
	}
	fake.mu.Lock()
	defer fake.mu.Unlock()
	for _, h := range fake.hits {
		if h == "POST /v1/apply" {
			return
		}
	}
	t.Fatal("the apply never reached dmzd")
}

// R-AI-1, R-AI-2: an invalid config is refused by the plan endpoint's answer, and its errors come back as a failed tool result.
func TestPlanInvalid_RAI1(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, _ := tokenFiles(t, dir)
	url, pin := tlsAPI(t, &fakeDmzd{})
	s := New(&Config{URL: url, CertSHA256: pin, TokenFile: planF}, nil)
	text, bad := call(t, s, "dmz_plan", map[string]any{"config": "# invalid_marker\n"})
	if !bad || !strings.Contains(text, "bad thing") {
		t.Fatalf("plan of an invalid document: %v %q", bad, text)
	}
}

// R-AI-2: a token of the wrong scope is refused by dmzd; the token is not in the answer.
func TestWrongToken_RAI2(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, _ := tokenFiles(t, dir)
	url, pin := tlsAPI(t, &fakeDmzd{})
	s := New(&Config{URL: url, CertSHA256: pin, TokenFile: planF, ApplyTokenFile: planF, AllowApply: true}, nil)
	call(t, s, "dmz_plan", map[string]any{"config": fixture(t)})
	text, bad := call(t, s, "dmz_apply", map[string]any{"plan_hash": planHash})
	if !bad || strings.Contains(text, planTok) {
		t.Fatalf("apply with a plan token: %v %q", bad, text)
	}
}

// R-AI-2: the certificate is checked against the pin: another pin is refused.
func TestPinRefused_RAI2(t *testing.T) {
	dir := t.TempDir()
	planF, _ := tokenFiles(t, dir)
	url, _ := tlsAPI(t, &fakeDmzd{})
	s := New(&Config{URL: url, CertSHA256: strings.Repeat("0", 64), TokenFile: planF}, nil)
	text, bad := call(t, s, "dmz_status", map[string]any{})
	if !bad || !strings.Contains(text, "not the pinned one") {
		t.Fatalf("a wrong pin: %v %q", bad, text)
	}
}

// R-AI-3: the local tools: validate, render, diagram, secrets_check, on text and on a path.
func TestLocalTools_RAI3(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := New(nil, nil)
	cfg := fixture(t)
	if text, bad := call(t, s, "dmz_validate", map[string]any{"config": cfg}); bad || !strings.Contains(text, `"valid": true`) {
		t.Fatalf("validate: %v %q", bad, text)
	}
	if text, bad := call(t, s, "dmz_validate", map[string]any{"config": "firewall: [\n"}); bad || !strings.Contains(text, `"valid": false`) {
		t.Fatalf("validate a broken document: %v %q", bad, text)
	}
	gw := writeFile(t, home, "gateway.yml", cfg, 0o600)
	if text, bad := call(t, s, "dmz_validate", map[string]any{"path": gw}); bad || !strings.Contains(text, `"valid": true`) {
		t.Fatalf("validate by path: %v %q", bad, text)
	}
	text, bad := call(t, s, "dmz_render", map[string]any{"path": gw})
	if bad || !strings.Contains(text, `"files"`) || !strings.Contains(text, `"rendered_sha256"`) || strings.Contains(text, "\\n") {
		t.Fatalf("render must list files and not contents: %v %q", bad, text)
	}
	if text, bad := call(t, s, "dmz_diagram", map[string]any{"config": cfg}); bad || !strings.Contains(text, "architecture") {
		t.Fatalf("diagram: %v %q", bad, text)
	}
}

// R-AI-7: dmz_features lists the states and the suggestions, advice only; a broken document is a tool failure.
func TestMCP_RAI7_Tool(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	s := New(nil, nil)
	text, bad := call(t, s, "dmz_features", map[string]any{"config": fixture(t)})
	if bad || !strings.Contains(text, `"features"`) || !strings.Contains(text, `"suggestions"`) || !strings.Contains(text, `"configured"`) {
		t.Fatalf("features: %v %q", bad, text)
	}
	if _, bad := call(t, s, "dmz_features", map[string]any{"config": "{"}); !bad {
		t.Fatal("a broken document must fail")
	}
}

// R-AI-4: secrets_check reports the state and the commands, never a value; it does not read the file.
func TestSecretsCheck_RAI4(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	s := New(nil, nil)
	const canary = "CANARY-SECRET-CONTENT-999"
	ok := writeFile(t, home, "ha.secret", canary, 0o600)
	open := writeFile(t, home, "open.secret", canary, 0o644)
	cfg := "routing:\n  ospf:\n    areas:\n      - interfaces:\n          - auth:\n              key_file: " + ok + "\n" +
		"ha:\n  auth_pass_file: " + open + "\n  sync_key_file: " + filepath.Join(home, "absent.key") + "\n"
	text, bad := call(t, s, "dmz_secrets_check", map[string]any{"config": cfg})
	if bad {
		t.Fatalf("secrets_check: %q", text)
	}
	if strings.Contains(text, canary) {
		t.Fatal("secrets_check returned the secret content")
	}
	for _, want := range []string{`"status": "ok"`, `"status": "bad-mode"`, `"status": "missing"`, "dmzctl secret set " + filepath.Join(home, "absent.key"), "chmod 600 " + open, "Never paste"} {
		if !strings.Contains(text, want) {
			t.Fatalf("secrets_check lacks %q: %q", want, text)
		}
	}
}
