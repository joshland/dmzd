// SPDX-License-Identifier: GPL-2.0-only

package metrics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"gopkg.in/yaml.v3"
)

// The shipped Prometheus rules, Alertmanager config and Grafana dashboard must parse, and every dmz_ metric they name must be one the exporter writes.
func TestContribObservability(t *testing.T) {
	dir := "../../contrib/observability"
	names := regexp.MustCompile(`dmz_[a-z0-9_]+`)
	check := func(path string) {
		b, err := os.ReadFile(filepath.Join(dir, path))
		if err != nil {
			t.Fatal(err)
		}
		for _, n := range names.FindAllString(string(b), -1) {
			if _, ok := help[n]; !ok {
				t.Errorf("%s uses %s, which the exporter does not write", path, n)
			}
		}
	}
	for _, f := range []string{"prometheus/dmzd.yml", "prometheus/dmzd.rules.yml", "alertmanager/alertmanager.yml", "grafana/provisioning.yml"} {
		b, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := yaml.Unmarshal(b, &v); err != nil {
			t.Errorf("%s: %v", f, err)
		}
		check(f)
	}
	b, err := os.ReadFile(filepath.Join(dir, "grafana/dmzd-overview.json"))
	if err != nil {
		t.Fatal(err)
	}
	var dash struct {
		Panels []struct {
			ID      int                     `json:"id"`
			Targets []struct{ Expr string } `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(b, &dash); err != nil {
		t.Fatal(err)
	}
	ids := map[int]bool{}
	for _, p := range dash.Panels {
		if ids[p.ID] || len(p.Targets) == 0 {
			t.Errorf("panel %d: duplicate id or no query", p.ID)
		}
		ids[p.ID] = true
	}
	check("grafana/dmzd-overview.json")
	check("grafana/dmzd-system.json") // R-API-16: the integrated dashboard (services, host, storage)
	check("grafana/dmzd-host.json")   // R-API-15: the host dashboard; its node_ metrics are checked against the pass-through sets in internal/api
	// the routing dashboard (BGP): same checks
	rb, err := os.ReadFile(filepath.Join(dir, "grafana/dmzd-routing.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rd struct {
		UID    string `json:"uid"`
		Panels []struct {
			ID      int                     `json:"id"`
			Targets []struct{ Expr string } `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(rb, &rd); err != nil {
		t.Fatal(err)
	}
	if rd.UID != "dmzd-routing" || len(rd.Panels) < 6 {
		t.Errorf("the routing dashboard: uid %q, %d panels", rd.UID, len(rd.Panels))
	}
	rids := map[int]bool{}
	for _, p := range rd.Panels {
		if rids[p.ID] || len(p.Targets) == 0 {
			t.Errorf("routing panel %d: duplicate id or no query", p.ID)
		}
		rids[p.ID] = true
	}
	check("grafana/dmzd-routing.json")
	// the HA guard and time dashboard
	hb, err := os.ReadFile(filepath.Join(dir, "grafana/dmzd-ha-time.json"))
	if err != nil {
		t.Fatal(err)
	}
	var hd struct {
		UID    string `json:"uid"`
		Panels []struct {
			ID      int                     `json:"id"`
			Targets []struct{ Expr string } `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(hb, &hd); err != nil {
		t.Fatal(err)
	}
	if hd.UID != "dmzd-ha-time" || len(hd.Panels) < 10 {
		t.Errorf("the HA and time dashboard: uid %q, %d panels", hd.UID, len(hd.Panels))
	}
	hids := map[int]bool{}
	for _, p := range hd.Panels {
		if hids[p.ID] || len(p.Targets) == 0 {
			t.Errorf("HA/time panel %d: duplicate id or no query", p.ID)
		}
		hids[p.ID] = true
	}
	check("grafana/dmzd-ha-time.json")
}

// R-LOG-14: the Loki side (Vector example, Loki rules, data source and logs dashboard) parses, and the dashboard has queries on every panel.
func TestContribObservability_Loki(t *testing.T) {
	dir := "../../contrib/observability"
	for _, f := range []string{"loki/dmzd.rules.yml", "grafana/datasources.yml"} {
		fb, err := os.ReadFile(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		var v any
		if err := yaml.Unmarshal(fb, &v); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
	vb, err := os.ReadFile(filepath.Join(dir, "vector/dmz.example.toml"))
	if err != nil || len(vb) == 0 {
		t.Errorf("the Vector example: %v", err)
	}
	lb, err := os.ReadFile(filepath.Join(dir, "grafana/dmzd-logs.json"))
	if err != nil {
		t.Fatal(err)
	}
	var ld struct {
		UID    string `json:"uid"`
		Panels []struct {
			ID      int                     `json:"id"`
			Targets []struct{ Expr string } `json:"targets"`
		} `json:"panels"`
	}
	if err := json.Unmarshal(lb, &ld); err != nil {
		t.Fatal(err)
	}
	if ld.UID != "dmzd-logs" || len(ld.Panels) < 5 {
		t.Errorf("the logs dashboard: uid %q, %d panels", ld.UID, len(ld.Panels))
	}
	ids := map[int]bool{}
	for _, p := range ld.Panels {
		if ids[p.ID] || len(p.Targets) == 0 {
			t.Errorf("logs panel %d: duplicate id or no query", p.ID)
		}
		ids[p.ID] = true
	}
}
