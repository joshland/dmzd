// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"bufio"
	"encoding/json"
	"io"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// roundTrip sends the lines to a server over io.Pipe and returns the reply lines.
func roundTrip(t *testing.T, s *Server, lines ...string) []string {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := s.Serve(inR, outW)
		_ = outW.Close()
		done <- err
	}()
	go func() {
		for _, l := range lines {
			_, _ = io.WriteString(inW, l+"\n")
		}
		_ = inW.Close()
	}()
	var got []string
	sc := bufio.NewScanner(outR)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		got = append(got, sc.Text())
	}
	if err := <-done; err != nil {
		t.Fatalf("Serve: %v", err)
	}
	return got
}

func decode(t *testing.T, line string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(line), &m); err != nil {
		t.Fatalf("reply is not JSON: %q", line)
	}
	return m
}

// R-AI-1: the protocol answers initialize, ping, tools/list and tools/call; notifications get no reply; unknown methods are -32601;
// malformed JSON is -32700.
func TestProtocol_RAI1(t *testing.T) {
	s := New(nil, nil)
	got := roundTrip(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":3,"method":"no/such"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"dmz_apply","arguments":{"plan_hash":"x"}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"arguments":{}}}`,
		`{not json`,
		`[{"jsonrpc":"2.0","id":6,"method":"ping"}]`,
		`{"jsonrpc":"2.0","id":7}`,
	)
	if len(got) != 8 {
		t.Fatalf("%d replies, want 8 (the notification has none): %q", len(got), got)
	}
	init := decode(t, got[0])["result"].(map[string]any)
	if init["protocolVersion"] != "2025-06-18" {
		t.Fatalf("protocolVersion %v", init["protocolVersion"])
	}
	info := init["serverInfo"].(map[string]any)
	if info["name"] != "dmz-mcp" || info["version"] != version.Version {
		t.Fatalf("serverInfo %v", info)
	}
	if caps := init["capabilities"].(map[string]any); caps["tools"] == nil {
		t.Fatalf("capabilities %v", caps)
	}
	cases := []struct {
		idx  int
		code float64
	}{{1, 0}, {2, -32601}, {3, -32601}, {4, -32602}, {5, -32700}, {6, -32600}, {7, -32600}}
	for _, tc := range cases {
		m := decode(t, got[tc.idx])
		if tc.code == 0 {
			if m["result"] == nil {
				t.Fatalf("reply %d: %v", tc.idx, m)
			}
			continue
		}
		e, _ := m["error"].(map[string]any)
		if e == nil || e["code"] != tc.code {
			t.Fatalf("reply %d: %v, want code %v", tc.idx, m, tc.code)
		}
	}
	if decode(t, got[5])["id"] != nil {
		t.Fatalf("a parse error has a null id: %v", got[5])
	}
}

// R-AI-1: without allow_apply the apply tools are not listed, and calling one is a method-not-found error.
func TestToolsList_RAI1(t *testing.T) {
	cases := []struct {
		name      string
		cfg       *Config
		wantApply bool
	}{
		{"local only", nil, false},
		{"allow without token", &Config{AllowApply: true}, false},
		{"token without allow", &Config{ApplyTokenFile: "/x"}, false},
		{"allow and token", &Config{AllowApply: true, ApplyTokenFile: "/x"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := New(tc.cfg, nil)
			got := roundTrip(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`)
			tools := decode(t, got[0])["result"].(map[string]any)["tools"].([]any)
			names := map[string]bool{}
			for _, x := range tools {
				m := x.(map[string]any)
				names[m["name"].(string)] = true
				if _, ok := m["inputSchema"].(map[string]any); !ok {
					t.Fatalf("%v has no inputSchema", m["name"])
				}
				if d, _ := m["description"].(string); d == "" {
					t.Fatalf("%v has no description", m["name"])
				}
			}
			for _, n := range []string{"dmz_apply", "dmz_confirm", "dmz_rollback"} {
				if names[n] != tc.wantApply {
					t.Fatalf("%s listed=%v, want %v", n, names[n], tc.wantApply)
				}
			}
			for _, n := range []string{"dmz_validate", "dmz_render", "dmz_diagram", "dmz_features", "dmz_secrets_check", "dmz_status", "dmz_test", "dmz_get_config", "dmz_plan"} {
				if !names[n] {
					t.Fatalf("%s is not listed", n)
				}
			}
			call := roundTrip(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dmz_apply","arguments":{"plan_hash":"x"}}}`)
			e, _ := decode(t, call[0])["error"].(map[string]any)
			if tc.wantApply {
				if e != nil {
					t.Fatalf("apply should be callable: %v", e)
				}
			} else if e == nil || e["code"] != float64(-32601) {
				t.Fatalf("disabled apply: %v, want -32601", call[0])
			}
		})
	}
}

// A tool failure is a result with isError true, with a text; the text is redacted.
func TestToolFailureIsResult_RAI1(t *testing.T) {
	s := New(nil, nil)
	got := roundTrip(t, s, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dmz_validate","arguments":{"config":"auth_pass: hunter2hunter2\n"}}}`)
	m := decode(t, got[0])
	if m["error"] != nil {
		t.Fatalf("a tool failure is a protocol error: %v", m)
	}
	res := m["result"].(map[string]any)
	if res["isError"] != true {
		t.Fatalf("isError %v", res["isError"])
	}
	text := res["content"].([]any)[0].(map[string]any)["text"].(string)
	if strings.Contains(text, "hunter2") || !strings.Contains(text, "config") {
		t.Fatalf("text %q", text)
	}
}

// R-AI-3: an argument that is not a JSON object, and one with both config and path, are refused by name.
func TestToolArguments_RAI3(t *testing.T) {
	s := New(nil, nil)
	got := roundTrip(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"dmz_validate","arguments":["x"]}}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"dmz_validate","arguments":{"config":"a: 1\n","path":"/x"}}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"dmz_validate","arguments":{}}}`,
	)
	for i, want := range []string{"JSON object", "not both", "give config"} {
		res := decode(t, got[i])["result"].(map[string]any)
		text := res["content"].([]any)[0].(map[string]any)["text"].(string)
		if res["isError"] != true || !strings.Contains(text, want) {
			t.Fatalf("reply %d: %v, want %q", i, res, want)
		}
	}
}
