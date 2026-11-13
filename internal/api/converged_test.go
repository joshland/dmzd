// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func reasonsText(out map[string]any) string {
	var b strings.Builder
	rs, _ := out["reasons"].([]any)
	for _, r := range rs {
		b.WriteString(r.(string) + "\n")
	}
	return b.String()
}

// R-API-9: a fresh host (nothing applied) is not converged and the answer names why; after the apply is confirmed and the units run, it is converged with no
// reasons; a pending apply makes it not converged again.
func TestConverged_RAPI9_ReasonsThenConverged(t *testing.T) {
	s, _ := newService(t)
	h := Handler(s)
	code, out := call(t, h, "GET", "/v1/status/converged", "")
	if code != 200 || out["converged"] != false {
		t.Fatalf("a fresh host: %d %v", code, out)
	}
	if rs := reasonsText(out); !strings.Contains(rs, "differs from the rendered one") {
		t.Errorf("reasons do not name the files: %q", rs)
	}
	if out["checked"] == nil {
		t.Errorf("no checked time: %v", out)
	}

	code, plan := call(t, h, "POST", "/v1/plan", "")
	if code != 200 {
		t.Fatalf("plan: %d %v", code, plan)
	}
	code, ap := call(t, h, "POST", "/v1/apply", `{"hash":"`+plan["hash"].(string)+`","window_minutes":1}`)
	if code != 200 {
		t.Fatalf("apply: %d %v", code, ap)
	}
	_, out = call(t, h, "GET", "/v1/status/converged", "")
	if out["converged"] != false || !strings.Contains(reasonsText(out), "waits for its confirm") {
		t.Errorf("an apply waiting for its confirm must not be converged: %v", out)
	}
	id := ap["pending"].(map[string]any)["id"].(string)
	if code, o := call(t, h, "POST", "/v1/confirm", `{"id":"`+id+`"}`); code != 200 {
		t.Fatalf("confirm: %d %v", code, o)
	}

	// the host now runs what was applied: every unit is enabled and active
	run := s.Mgr.Run.(*apply.FakeRunner)
	run.On(`^systemctl is-enabled `, apply.Result{Stdout: "enabled\n"})
	run.On(`^systemctl is-active `, apply.Result{Stdout: "active\n"})
	run.On(`^systemctl is-(enabled|active) (keepalived|conntrackd)`, apply.Result{Stdout: "disabled\n", Code: 1}) // not wanted on a standalone node
	run.On(`^systemctl is-active NetworkManager`, apply.Result{Stdout: "inactive\n", Code: 3})
	_, out = call(t, h, "GET", "/v1/status/converged", "")
	if out["converged"] != true || reasonsText(out) != "" {
		t.Errorf("after the confirmed apply: %v", out)
	}
	if rs, ok := out["reasons"].([]any); !ok || len(rs) != 0 {
		t.Errorf("reasons must be an empty list, not null: %v", out["reasons"])
	}
}

// R-API-9: a document that does not validate is not converged, with the error as the reason; the check changes nothing and answers 200.
func TestConverged_RAPI9_BadDocumentIsAReason(t *testing.T) {
	s, cfg := newService(t)
	if err := os.WriteFile(cfg, []byte("hostname: x\n"), 0o640); err != nil {
		t.Fatal(err)
	}
	code, out := call(t, Handler(s), "GET", "/v1/status/converged", "")
	if code != 200 || out["converged"] != false || !strings.Contains(reasonsText(out), "does not validate") {
		t.Errorf("%d %v", code, out)
	}
}

// R-API-9: with HA configured the VRRP state must be MASTER or BACKUP; a missing state file and FAULT are reasons.
func TestConverged_RAPI9_HAMustBeSettled(t *testing.T) {
	s, cfg := newService(t)
	b, err := os.ReadFile("../../reference/examples/gateway-ha-6in4.yml")
	if err != nil {
		t.Skipf("no HA example: %v", err)
	}
	if err := os.WriteFile(cfg, b, 0o640); err != nil {
		t.Fatal(err)
	}
	s.Root = t.TempDir()
	state := filepath.Join(s.Root, "run/dmz/ha.state")
	if err := os.MkdirAll(filepath.Dir(state), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ write, want string }{
		{"", "HA has no state yet"},
		{"FAULT\n", "HA is not settled: state FAULT"},
	} {
		os.Remove(state)
		if tc.write != "" {
			if err := os.WriteFile(state, []byte(tc.write), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		_, out := call(t, Handler(s), "GET", "/v1/status/converged", "")
		if !strings.Contains(reasonsText(out), tc.want) {
			t.Errorf("state %q: want reason %q, got %q", tc.write, tc.want, reasonsText(out))
		}
	}
	if err := os.WriteFile(state, []byte("BACKUP\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	_, out := call(t, Handler(s), "GET", "/v1/status/converged", "")
	if out["ha"] != "BACKUP" || strings.Contains(reasonsText(out), "HA has no state") || strings.Contains(reasonsText(out), "HA is not settled") {
		t.Errorf("BACKUP is settled: %v", out)
	}
}

// R-API-9: the route needs the read scope only, like the other status routes.
func TestConverged_RAPI9_NeedsReadScope(t *testing.T) {
	if got := NeedScope("GET", "/v1/status/converged"); got != "read" {
		t.Errorf("scope %q", got)
	}
	h, tk, _ := authChain(t)
	sec, _, _ := tk.Create("r", "read")
	if code := doReq(h, "GET", "/v1/status/converged", sec, ""); code == 401 || code == 403 {
		t.Errorf("a read token is refused: %d", code)
	}
	if code := doReq(h, "GET", "/v1/status/converged", "", ""); code != 401 {
		t.Errorf("no token: %d", code)
	}
}
