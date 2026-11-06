// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"os"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// routesModel is the standalone example with the given v2 routes section appended.
func routesModel(t *testing.T, routes string) *model.Model {
	t.Helper()
	b, err := os.ReadFile("../../reference/examples/gateway-standalone.yml")
	if err != nil {
		t.Fatal(err)
	}
	text := string(b) + "\nschema_version: 2\n"
	if routes != "" {
		text += "routes:\n" + routes
	}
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

// TestRoutes_RRT2 renders each route as a [Route] of its zone's .network, with the zone defaulted from via.
func TestRoutes_RRT2(t *testing.T) {
	const net = "/etc/systemd/network/10-dmz-lan.network"
	for _, tc := range []struct {
		name, routes string
		want         []string
		wantRoute    model.Route
	}{
		{"default zone, metric and name", "  - {to: 10.77.0.0/16, via: 10.10.0.2, metric: 100}\n",
			[]string{"\n[Route]\nDestination=10.77.0.0/16\nGateway=10.10.0.2\nMetric=100\n"},
			model.Route{Zone: "lan0", Name: "10.77.0.0/16", Metric: 100}},
		{"no metric, named", "  - {to: 10.77.0.0/16, via: 10.10.0.2, name: core}\n",
			[]string{"\n[Route]\nDestination=10.77.0.0/16\nGateway=10.10.0.2\n"},
			model.Route{Zone: "lan0", Name: "core"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := routesModel(t, tc.routes)
			if len(m.Routes) != 1 || m.Routes[0].Zone != tc.wantRoute.Zone || m.Routes[0].Name != tc.wantRoute.Name || m.Routes[0].Metric != tc.wantRoute.Metric {
				t.Fatalf("resolved %+v, want %+v", m.Routes, tc.wantRoute)
			}
			f := Render(m).File(net)
			if f == nil {
				t.Fatal("no zone network file")
			}
			for _, w := range tc.want {
				if !strings.Contains(f.Content, w) {
					t.Errorf("zone network lacks %q:\n%s", w, f.Content)
				}
			}
		})
	}
}

// TestRoutes_RRT2_NoRoutes: without routes the zone network has no [Route] section (the goldens stay as they are).
func TestRoutes_RRT2_NoRoutes(t *testing.T) {
	m := routesModel(t, "")
	if f := Render(m).File("/etc/systemd/network/10-dmz-lan.network"); f == nil || strings.Contains(f.Content, "[Route]") {
		t.Errorf("unexpected [Route] without routes: %v", f)
	}
}
