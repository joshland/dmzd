// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

// R-API-13: every /v1/emergency route registered in server.go is in openapi.json with its method, scope admin and a root-socket-only description, and the
// status schema has no token. The routes are read from the source, so a new route that is not documented fails here.
func TestOpenAPI_RAPI13_EmergencyRoutesAreDocumented(t *testing.T) {
	src, err := os.ReadFile("server.go")
	if err != nil {
		t.Fatal(err)
	}
	routes := regexp.MustCompile(`mux\.HandleFunc\("([A-Z]+) (/v1/emergency[^"]*)"`).FindAllStringSubmatch(string(src), -1)
	if len(routes) < 3 {
		t.Fatalf("found %d emergency routes in server.go, want at least POST, GET, DELETE", len(routes))
	}
	var doc struct {
		Paths      map[string]map[string]map[string]any `json:"paths"`
		Components struct {
			Schemas map[string]struct {
				Properties map[string]any `json:"properties"`
			} `json:"schemas"`
		} `json:"components"`
	}
	if err := json.Unmarshal(OpenAPI, &doc); err != nil {
		t.Fatal(err)
	}
	for _, r := range routes {
		op := doc.Paths[r[2]][strings.ToLower(r[1])]
		if op == nil {
			t.Errorf("openapi.json lacks %s %s", r[1], r[2])
			continue
		}
		if op["x-scope"] != "admin" {
			t.Errorf("%s %s: x-scope = %v, want admin", r[1], r[2], op["x-scope"])
		}
		if d, _ := op["description"].(string); !strings.Contains(d, "Root-only unix socket") {
			t.Errorf("%s %s: the description does not say root socket only", r[1], r[2])
		}
	}
	st, ok := doc.Components.Schemas["EmergencyStatus"]
	if !ok {
		t.Fatal("no EmergencyStatus schema")
	}
	if _, has := st.Properties["token"]; has {
		t.Error("the status schema must not have a token")
	}
}
