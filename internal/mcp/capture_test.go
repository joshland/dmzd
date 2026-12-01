// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// R-AI-13: dmz_capture is listed and callable only with allow_capture and a capture token file; without them it is an unknown tool.
func TestCapture_RAI13_ToolGating(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	capF := writeFile(t, dir, "capture.token", capTok+"\n", 0o600)
	planF, _ := tokenFiles(t, dir)
	for _, tc := range []struct {
		name string
		cfg  Config
		want bool
	}{
		{"default", Config{TokenFile: planF}, false},
		{"token file without the flag", Config{TokenFile: planF, CaptureTokenFile: capF}, false},
		{"flag without a token file", Config{TokenFile: planF, AllowCapture: true}, false},
		{"both", Config{TokenFile: planF, CaptureTokenFile: capF, AllowCapture: true}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := New(&tc.cfg, nil)
			listed := false
			for _, x := range s.available() {
				if x.Name == "dmz_capture" {
					listed = true
				}
			}
			if listed != tc.want {
				t.Fatalf("listed=%v, want %v", listed, tc.want)
			}
			got := roundTrip(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dmz_capture","arguments":{"interface":"wan0","ports":[80]}}}`)
			e, _ := decode(t, got[0])["error"].(map[string]any)
			if (e == nil) != tc.want {
				t.Fatalf("callable=%v, want %v: %s", e == nil, tc.want, got[0])
			}
		})
	}
}

// R-AI-13: the tool forwards the typed fields with the capture token (the plan token is not accepted by the route), returns the findings with their hints, and
// refuses an argument that is not a typed field (a filter expression).
func TestCapture_RAI13_ToolForwardsTypedFields(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, _ := tokenFiles(t, dir)
	capF := writeFile(t, dir, "capture.token", capTok+"\n", 0o600)
	fake := &fakeDmzd{}
	url, pin := tlsAPI(t, fake)
	s := New(&Config{URL: url, CertSHA256: pin, TokenFile: planF, CaptureTokenFile: capF, AllowCapture: true}, nil)

	text, bad := call(t, s, "dmz_capture", map[string]any{"interface": "wan0", "hosts": []string{"93.184.216.34"}, "ports": []int{443}, "protocol": "tcp", "direction": "out"})
	if bad || !strings.Contains(text, "missing-nat") || !strings.Contains(text, "nat-heal") || !strings.Contains(text, "1 finding") {
		t.Fatalf("result: %v %q", bad, text)
	}
	fake.mu.Lock()
	body := fake.capBody
	fake.mu.Unlock()
	var sent map[string]any
	_ = json.Unmarshal([]byte(body), &sent)
	if sent["interface"] != "wan0" || sent["protocol"] != "tcp" || sent["direction"] != "out" || len(sent) != 5 {
		t.Errorf("forwarded: %s", body)
	}
	for _, args := range []map[string]any{
		{"interface": "wan0", "filter": "port 80 or port 22"},
		{"ports": []int{80}},
	} {
		fake.mu.Lock()
		fake.capBody = ""
		fake.mu.Unlock()
		if text, bad := call(t, s, "dmz_capture", args); !bad || !strings.Contains(text, "typed fields") {
			t.Errorf("%v: %v %q", args, bad, text)
		}
		fake.mu.Lock()
		if fake.capBody != "" {
			t.Errorf("%v reached dmzd", args)
		}
		fake.mu.Unlock()
	}
	if d := lookupTool("dmz_capture").Description; !strings.Contains(d, "BOTH") || !strings.Contains(d, "direction out on the WAN") || !strings.Contains(d, "hint") {
		t.Errorf("the description must tell the model to capture both sides and read the hints: %q", d)
	}
}

func lookupTool(name string) *tool {
	for _, t := range allTools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

// R-AI-13, R-AI-11: setup creates the capture token only with --allow-capture, with a warning, mode 0600, never printed; the config then enables it.
func TestSetup_RAI13_CaptureNeedsTheFlag(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		want bool
	}{
		{"default", nil, false},
		{"allow-capture", []string{"--allow-capture"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st := newSetupTest(t)
			code, out, errs := st.setup(st.base(tc.args...)...)
			if code != 0 {
				t.Fatalf("exit %d: %s", code, errs)
			}
			p := filepath.Join(st.home, ".config", "dmz", "capture.token")
			if _, err := os.Stat(p); (err == nil) != tc.want {
				t.Fatalf("capture token exists %v, want %v", err == nil, tc.want)
			}
			if tc.want && mode(t, p) != 0o600 {
				t.Errorf("mode %o", mode(t, p))
			}
			if strings.Contains(errs, "CAPTURE") != tc.want {
				t.Errorf("warning %q", errs)
			}
			if strings.Contains(out, testCaptureTok) || strings.Contains(errs, testCaptureTok) {
				t.Error("the capture token was printed")
			}
			c, _ := LoadConfig(filepath.Join(st.home, ".config", "dmz", "mcp.json"))
			if c.AllowCapture != tc.want || c.CaptureEnabled() != tc.want {
				t.Errorf("allow_capture %v enabled %v", c.AllowCapture, c.CaptureEnabled())
			}
			for _, cmd := range st.run.calls {
				if strings.Contains(cmd, "token create") && strings.HasSuffix(cmd, " capture") != (strings.Contains(cmd, "assistant-capture")) {
					t.Errorf("command %q", cmd)
				}
			}
		})
	}
}
