// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"os"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// TestApply_RCLI57_MarkerOnlyOnSuccessAndOnlyWithTheField: a successful apply that says managed_by "terraform" writes the marker; one without the field, one with
// another value and one that fails (invalid document) leave the box unmarked; a second apply leaves the first marker as it was.
func TestApply_RCLI57_MarkerOnlyOnSuccessAndOnlyWithTheField(t *testing.T) {
	good := func(t *testing.T, cfg string) string { b, _ := os.ReadFile(cfg); return string(b) }
	cases := []struct {
		name      string
		managedBy string
		invalid   bool
		want      bool
	}{
		{"terraform", "terraform", false, true},
		{"no field", "", false, false},
		{"another client", "ansible", false, false},
		{"terraform but the apply fails", "terraform", true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, cfg := newService(t)
			s.Root = t.TempDir()
			doc := good(t, cfg)
			if tc.invalid {
				doc = "hostname: x\n"
			}
			req, _ := json.Marshal(ApplyRequest{Document: doc, WindowMinutes: 1, ManagedBy: tc.managedBy})
			call(t, Handler(s), "POST", "/v1/apply", string(req))
			m, err := managed.Read(s.Root)
			if err != nil || (m != nil) != tc.want {
				t.Errorf("marker %+v (err %v), want present %v", m, err, tc.want)
			}
		})
	}
	t.Run("kept", func(t *testing.T) {
		s, cfg := newService(t)
		s.Root = t.TempDir()
		req, _ := json.Marshal(ApplyRequest{Document: good(t, cfg), WindowMinutes: 1, ManagedBy: "terraform"})
		h := Handler(s)
		_, out := call(t, h, "POST", "/v1/apply", string(req))
		first, _ := managed.Read(s.Root)
		id, _ := out["pending"].(map[string]any)["id"].(string)
		call(t, h, "POST", "/v1/confirm", `{"id":"`+id+`"}`)
		call(t, h, "POST", "/v1/apply", string(req))
		again, _ := managed.Read(s.Root)
		if first == nil || again == nil || !first.Since.Equal(again.Since) {
			t.Errorf("first %+v, again %+v", first, again)
		}
	})
}
