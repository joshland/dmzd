// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
)

// TestPush_RCFG68_ASchemaSkewPausesTheSync (Q-CFG-19 point 4): while the two nodes' configurations are at different schema numbers the push is refused
// before anything is planned (cause schema-skew, the peer's document untouched), the status names both numbers and the skew, and the push goes
// through again once both are the same. A peer that sends no number is schema 2.
func TestPush_RCFG68_ASchemaSkewPausesTheSync(t *testing.T) {
	a, _, bCfg := twoNodes(t)
	prepend(t, a.ConfigPath, "schema_version: 2\n")
	prepend(t, bCfg, "schema_version: 3\n") // the peer was migrated first
	edit(t, a.ConfigPath, "wan_to_local: [icmp]", "wan_to_local: [icmp, ssh]")
	before, _ := os.ReadFile(bCfg)
	_, err := a.Push(context.Background(), 1)
	if err == nil || !strings.Contains(err.Error(), "schema skew") || !strings.Contains(err.Error(), "on this node (schema 2) run `dmzctl migrate upgrade`") {
		t.Fatalf("the push is refused with the skew: %v", err)
	}
	if after, _ := os.ReadFile(bCfg); string(after) != string(before) {
		t.Error("the peer's document changed on a refused push")
	}
	if r, _ := ReadSyncResults(a.Root); r["push"].OK || r["push"].Cause != "schema-skew" {
		t.Errorf("recorded as schema-skew: %+v", r["push"])
	}
	st, err := a.SyncStatus(context.Background())
	if err != nil || st.SchemaVersion != 2 || st.PeerSchemaVersion != 3 || !strings.Contains(st.SchemaSkew, "schema skew") {
		t.Errorf("the status names both schemas: %+v %v", st, err)
	}
	if c := alerts.SchemaSkewConds(CheckSchema(2, 3), false); len(c) != 1 || c[0].ID != "AL-HA-16" || c[0].Subject != "schema" {
		t.Errorf("AL-HA-16 schema: %+v", c)
	}
	if c := alerts.SchemaSkewConds(CheckSchema(2, 3), true); len(c) != 0 {
		t.Errorf("quiet with sync switched off: %+v", c)
	}
	edit(t, a.ConfigPath, "schema_version: 2", "schema_version: 3") // now this node too
	a.PeerOverride.Schema = 3
	if res, err := a.Push(context.Background(), 1); err != nil || !res.Changed {
		t.Fatalf("the same schema: the push goes through: %+v %v", res, err)
	}
	if err := CheckSchema(2, 0); err != nil {
		t.Errorf("a peer without the number is schema 2: %v", err)
	}
	if err := CheckSchema(1, 3); err != nil {
		t.Errorf("a schema 1 node has no pair: not gated: %v", err)
	}
}

func prepend(t *testing.T, path, line string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, append([]byte(line), b...), 0o640); err != nil {
		t.Fatal(err)
	}
}

// TestReceiver_RCFG68_RefusesASenderOnAnotherSchema: plan and apply from a sender whose X-DMZ-Schema differs are refused with 409 and schema_skew;
// a sender without the header is schema 2.
func TestReceiver_RCFG68_RefusesASenderOnAnotherSchema(t *testing.T) {
	b, cfg := newService(t)
	prepend(t, cfg, "schema_version: 2\n")
	h := Handler(b)
	for _, c := range []struct {
		header string
		skew   bool
	}{{"2", false}, {"", false}, {"3", true}, {"4", true}} {
		for _, ep := range []string{"/v1/sync/plan", "/v1/sync/apply"} {
			req := httptest.NewRequest("POST", ep, strings.NewReader(`{"sections":{}}`))
			req.Header.Set("X-DMZ-Pair", "1")
			if c.header != "" {
				req.Header.Set(SchemaHeader, c.header)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			got := w.Code == 409 && strings.Contains(w.Body.String(), `"schema_skew":true`)
			if got != c.skew {
				t.Errorf("%s with %q: skew %v, got %d %s", ep, c.header, c.skew, w.Code, w.Body.String())
			}
		}
	}
	if sh, err := b.SharedNow(); err != nil || sh.SchemaVersion != 2 {
		t.Errorf("the shared sections carry the schema: %+v %v", sh, err)
	}
}
