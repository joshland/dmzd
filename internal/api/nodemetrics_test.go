// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

// R-API-15: the two paths pass a fixed collector set through to the exporter, the request cannot change it, and a missing or broken
// exporter is a 503 that names the fix.
func TestNodeMetrics_RAPI15_PassThrough(t *testing.T) {
	var asked [][]string
	exp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Query()["collect[]"])
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		_, _ = w.Write([]byte("node_load1 0.5\n"))
	}))
	defer exp.Close()
	s, _ := newService(t)
	s.NodeExporter = exp.URL + "/metrics"
	h := Handler(s)
	cases := []struct {
		path string
		want []string
	}{
		{"/metrics/node", NodeFast},
		{"/metrics/node/slow", NodeSlow},
		{"/metrics/node?collect[]=textfile&collect[]=processes", NodeFast}, // the request's own choice is ignored
	}
	for _, c := range cases {
		asked = nil
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", c.path, nil))
		if rec.Code != 200 || rec.Body.String() != "node_load1 0.5\n" || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/plain") {
			t.Errorf("%s: %d %q %q", c.path, rec.Code, rec.Body.String(), rec.Header().Get("Content-Type"))
		}
		if len(asked) != 1 || !reflect.DeepEqual(asked[0], c.want) {
			t.Errorf("%s: the exporter was asked for %v, want %v", c.path, asked, c.want)
		}
	}
	for _, need := range []string{"interrupts", "softirqs", "cpu", "meminfo", "vmstat", "diskstats"} { // the owner's list: io, swap, memory, cpu, interrupts
		if !contains(NodeFast, need) {
			t.Errorf("the fast set lacks %s", need)
		}
	}
	for _, need := range []string{"ethtool", "netstat", "softnet"} {
		if !contains(NodeSlow, need) || contains(NodeFast, need) {
			t.Errorf("%s belongs to the slow set only", need)
		}
	}
}

func TestNodeMetrics_RAPI15_ExporterProblemsAre503WithTheFix(t *testing.T) {
	broken := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "boom", 500) }))
	defer broken.Close()
	huge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(strings.Repeat("x", nodeMaxBytes+10)))
	}))
	defer huge.Close()
	down := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	downURL := down.URL
	down.Close()
	for name, u := range map[string]string{"down": downURL, "500": broken.URL, "too large": huge.URL} {
		s, _ := newService(t)
		s.NodeExporter = u + "/metrics"
		rec := httptest.NewRecorder()
		Handler(s).ServeHTTP(rec, httptest.NewRequest("GET", "/metrics/node", nil))
		if rec.Code != http.StatusServiceUnavailable || !strings.Contains(rec.Body.String(), "install prometheus-node-exporter") {
			t.Errorf("%s: %d %q", name, rec.Code, rec.Body.String())
		}
	}
}

func TestNodeMetrics_RAPI15_ReadScopeAndDocumented(t *testing.T) {
	for _, p := range []string{"/metrics/node", "/metrics/node/slow"} {
		if got := NeedScope("GET", p); got != "read" {
			t.Errorf("%s needs %q, want read (the token Prometheus already has)", p, got)
		}
	}
	s, _ := newService(t)
	_, out := call(t, Handler(s), "GET", "/v1/openapi.json", "")
	paths, _ := out["paths"].(map[string]any)
	for _, p := range []string{"/metrics/node", "/metrics/node/slow"} {
		if _, ok := paths[p]; !ok {
			t.Errorf("openapi.json lacks %s", p)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// R-API-15: every node_ metric the shipped host dashboard and the Prometheus jobs use comes from a collector the pass-through asks for,
// so no panel stays empty because its collector is not in a set.
func TestNodeDashboard_RAPI15_UsesOnlyPassedThroughCollectors(t *testing.T) {
	collector := map[string]string{
		"node_cpu_": "cpu", "node_memory_": "meminfo", "node_vmstat_": "vmstat", "node_disk_": "diskstats", "node_load": "loadavg",
		"node_pressure_": "pressure", "node_interrupts_": "interrupts", "node_softirqs_": "softirqs", "node_network_": "netdev",
		"node_filesystem_": "filesystem", "node_softnet_": "softnet", "node_ethtool_": "ethtool", "node_netstat_": "netstat",
		"node_edac_": "edac", "node_hwmon_": "hwmon",
	}
	sets := append(append([]string{}, NodeFast...), NodeSlow...)
	re := regexp.MustCompile(`node_[a-z0-9_]+`)
	// R-API-16: the integrated system dashboard uses the same pass-through sets
	for file, uid := range map[string]string{"dmzd-host.json": "dmzd-host", "dmzd-system.json": "dmzd-system"} {
		b, err := os.ReadFile("../../contrib/observability/grafana/" + file)
		if err != nil {
			t.Fatal(err)
		}
		var dash struct {
			UID    string `json:"uid"`
			Panels []struct {
				ID      int                     `json:"id"`
				Type    string                  `json:"type"`
				Targets []struct{ Expr string } `json:"targets"`
			} `json:"panels"`
		}
		if err := json.Unmarshal(b, &dash); err != nil {
			t.Fatal(err)
		}
		if dash.UID != uid {
			t.Errorf("%s: uid %q", file, dash.UID)
		}
		ids := map[int]bool{}
		for _, p := range dash.Panels {
			if ids[p.ID] {
				t.Errorf("duplicate panel id %d", p.ID)
			}
			ids[p.ID] = true
			if p.Type != "row" && len(p.Targets) == 0 {
				t.Errorf("panel %d has no query", p.ID)
			}
			for _, tg := range p.Targets {
				for _, m := range re.FindAllString(tg.Expr, -1) {
					c := ""
					for prefix, name := range collector {
						if strings.HasPrefix(m, prefix) {
							c = name
						}
					}
					if c == "" || !contains(sets, c) {
						t.Errorf("%s: panel %d uses %s, whose collector %q is not passed through", file, p.ID, m, c)
					}
				}
			}
		}
	}
	y, err := os.ReadFile("../../contrib/observability/prometheus/dmzd.yml")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"metrics_path: /metrics/node\n", "metrics_path: /metrics/node/slow\n", "job_name: dmzd-node-slow"} {
		if !strings.Contains(string(y), want) {
			t.Errorf("prometheus/dmzd.yml lacks %q", want)
		}
	}
}

// R-API-15: the exporter runs exactly the collectors dmzd passes through (the dmzd-prometheus drop-in), no fewer and no more.
func TestNodeDropIn_RAPI15_RunsExactlyThePassedThroughCollectors(t *testing.T) {
	b, err := os.ReadFile("../../packaging/arch/node-exporter-dmzd.conf")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, m := range regexp.MustCompile(`--collector\.([a-z0-9]+)(?:[ \n]|$)`).FindAllStringSubmatch(string(b), -1) {
		if m[1] != "disable" { // --collector.disable-defaults
			got[m[1]] = true
		}
	}
	want := map[string]bool{}
	for _, c := range append(append([]string{}, NodeFast...), NodeSlow...) {
		want[c] = true
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("the drop-in runs %v, the pass-through asks for %v", got, want)
	}
}
