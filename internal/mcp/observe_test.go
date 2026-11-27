// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// observeServer is a server against the fake dmzd (pinned TLS, plan token), with discovery kept off this machine's real loopback ports and dmz_rates'
// pause shortened.
func observeServer(t *testing.T, prom, graf *Endpoint) (*Server, *fakeDmzd) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	planF, _ := tokenFiles(t, dir)
	fake := &fakeDmzd{}
	u, pin := tlsAPI(t, fake)
	oldP, oldG, oldW := loopbackPrometheus, loopbackGrafana, rateWait
	loopbackPrometheus, loopbackGrafana = "http://127.0.0.1:1", "http://127.0.0.1:1"
	rateWait = func(time.Duration) <-chan time.Time { return time.After(20 * time.Millisecond) }
	t.Cleanup(func() { loopbackPrometheus, loopbackGrafana, rateWait = oldP, oldG, oldW })
	return New(&Config{URL: u, CertSHA256: pin, TokenFile: planF, Prometheus: prom, Grafana: graf}, nil), fake
}

// TestMetrics_RAI9_FilteredScrape: dmz_metrics reads a set over the API, filters by name, label and zero, and names each family's type and help; a host
// set that does not answer says why (the 503 text).
func TestMetrics_RAI9_FilteredScrape(t *testing.T) {
	s, _ := observeServer(t, nil, nil)
	text, bad := call(t, s, "dmz_metrics", map[string]any{"match": "dropped", "nonzero": true})
	if bad || !strings.Contains(text, `dmz_link_rx_dropped_total{iface="wan0"} 140`) || strings.Contains(text, `lan0`) ||
		!strings.Contains(text, "# dmz_link_rx_dropped_total (counter): received packets dropped by the interface") || strings.Contains(text, "conntrack") {
		t.Errorf("filtered: %v\n%s", bad, text)
	}
	if text, bad := call(t, s, "dmz_metrics", map[string]any{"set": "node"}); bad || !strings.Contains(text, "node_load1 0.5") {
		t.Errorf("node: %v %s", bad, text)
	}
	if text, bad := call(t, s, "dmz_metrics", map[string]any{"set": "node_slow"}); !bad || !strings.Contains(text, "install dmzd-prometheus") {
		t.Errorf("node_slow: %v %s", bad, text)
	}
	if text, bad := call(t, s, "dmz_metrics", map[string]any{"match": "("}); !bad || !strings.Contains(text, "not a regular expression") {
		t.Errorf("bad regexp: %v %s", bad, text)
	}
}

// TestRates_RAI9_ErrorCountersThatMoved: two readings give per-second rates of the counters that moved; the errors preset keeps drops and leaves out
// bytes and gauges; a counter that did not move and an unreachable set are reported, not failed.
func TestRates_RAI9_ErrorCountersThatMoved(t *testing.T) {
	s, _ := observeServer(t, nil, nil)
	text, bad := call(t, s, "dmz_rates", map[string]any{"seconds": 5})
	if bad || !strings.Contains(text, `dmz_link_rx_dropped_total{iface="wan0"} [dmzd]`) || !strings.Contains(text, "40 ") ||
		strings.Contains(text, "rx_bytes") || strings.Contains(text, "conntrack") || strings.Contains(text, `iface="lan0"`) ||
		!strings.Contains(text, "note: node_slow:") || !strings.Contains(text, "1 moved") {
		t.Errorf("errors preset: %v\n%s", bad, text)
	}
	if text, bad := call(t, s, "dmz_rates", map[string]any{"set": "dmzd", "preset": "traffic"}); bad || !strings.Contains(text, "dmz_link_rx_bytes_total") || strings.Contains(text, "dropped") {
		t.Errorf("traffic preset: %v\n%s", bad, text)
	}
}

// TestAlerts_RAI9: dmz_alerts is GET /v1/alerts.
func TestAlerts_RAI9(t *testing.T) {
	s, _ := observeServer(t, nil, nil)
	if text, bad := call(t, s, "dmz_alerts", map[string]any{}); bad || !strings.Contains(text, "AL-SVC-1") {
		t.Errorf("%v %s", bad, text)
	}
}

// fakeProm answers buildinfo, an instant query and a range query; it requires the bearer token when one is set.
func fakeProm(t *testing.T, token string) (string, *[]string) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.Path+"?"+r.URL.RawQuery)
		if token != "" && r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(401)
			io.WriteString(w, `{"status":"error","error":"unauthorized"}`)
			return
		}
		switch r.URL.Path {
		case "/api/v1/status/buildinfo":
			io.WriteString(w, `{"status":"success","data":{"version":"3.0.0"}}`)
		case "/api/v1/query":
			if strings.Contains(r.URL.Query().Get("query"), "up{") {
				io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"job":"dmzd","instance":"192.0.2.1:8443"},"value":[1,"1"]},{"metric":{"job":"dmzd-node","instance":"192.0.2.1:8443"},"value":[1,"0"]}]}}`)
				return
			}
			io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[{"metric":{"iface":"wan0"},"value":[1700000000,"2.5"]}]}}`)
		case "/api/v1/query_range":
			io.WriteString(w, `{"status":"success","data":{"resultType":"matrix","result":[{"metric":{"__name__":"x","iface":"wan0"},"values":[[1700000000,"1"],[1700000060,"1"],[1700000120,"9"],[1700000180,"2"]]}]}}`)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, &seen
}

// TestProm_RAI9_QueryRangeAndDiscovery: dmz_prom_query and dmz_prom_range go to the configured Prometheus with its token; a range is summarised
// (min, avg, max and when, first, last, change, a sparkline); dmz_observability lists the dmzd jobs and says which is down; without a Prometheus
// the tools say how to configure one.
func TestProm_RAI9_QueryRangeAndDiscovery(t *testing.T) {
	dir := t.TempDir()
	promTok := writeFile(t, dir, "prom.token", "prom-secret-token\n", 0o600)
	pu, seen := fakeProm(t, "prom-secret-token")
	s, _ := observeServer(t, &Endpoint{URL: pu, TokenFile: promTok}, &Endpoint{URL: "https://grafana.example.invalid"})
	if text, bad := call(t, s, "dmz_prom_query", map[string]any{"query": "rate(dmz_link_rx_dropped_total[5m])"}); bad || !strings.Contains(text, `{iface="wan0"} 2.5`) {
		t.Errorf("query: %v %s", bad, text)
	}
	text, bad := call(t, s, "dmz_prom_range", map[string]any{"query": "x", "since": "1h"})
	if bad || !strings.Contains(text, `x{iface="wan0"}`) || !strings.Contains(text, "min 1  avg 3.25  max 9") || !strings.Contains(text, "change 1") ||
		!strings.ContainsAny(text, "▁█") {
		t.Errorf("range: %v\n%s", bad, text)
	}
	if !strings.Contains(strings.Join(*seen, " "), "step=15") {
		t.Errorf("1h in about 240 steps is 15 s: %v", *seen)
	}
	if strings.Contains(text, "prom-secret-token") {
		t.Error("the token is in the answer")
	}
	text, bad = call(t, s, "dmz_observability", map[string]any{})
	if bad || !strings.Contains(text, "job dmzd ") || !strings.Contains(text, "job dmzd-node ") || !strings.Contains(text, "DOWN") ||
		!strings.Contains(text, "node_slow") || !strings.Contains(text, "install dmzd-prometheus") {
		t.Errorf("observability: %v\n%s", bad, text)
	}
	text, bad = call(t, s, "dmz_grafana_links", map[string]any{"dashboard": "system", "instance": "192.0.2.1:8443", "since": "24h"})
	if bad || text != "system    https://grafana.example.invalid/d/dmzd-system?from=now-24h&to=now&var-instance=192.0.2.1%3A8443\n" {
		t.Errorf("links: %v %q", bad, text)
	}
	// no Prometheus configured and none on loopback
	s2, _ := observeServer(t, nil, nil)
	if text, bad := call(t, s2, "dmz_prom_query", map[string]any{"query": "up"}); !bad || !strings.Contains(text, "prometheus.url") {
		t.Errorf("no prometheus: %v %s", bad, text)
	}
	if text, bad := call(t, s2, "dmz_grafana_links", map[string]any{}); !bad || !strings.Contains(text, "grafana.url") {
		t.Errorf("no grafana: %v %s", bad, text)
	}
	if text, bad := call(t, s2, "dmz_prom_range", map[string]any{"query": "x", "since": "40d"}); !bad || !strings.Contains(text, "at most 31d") {
		t.Errorf("window: %v %s", bad, text)
	}
}

// TestConfig_RAI9_Endpoints: prometheus and grafana take an http(s) URL; anything else is refused.
func TestConfig_RAI9_Endpoints(t *testing.T) {
	dir := t.TempDir()
	ok := writeFile(t, dir, "ok.json", `{"prometheus":{"url":"http://prom.example.invalid:9090/","token_file":"~/p.token"},"grafana":{"url":"https://g.example.invalid"}}`, 0o600)
	c, err := LoadConfig(ok)
	if err != nil || c.Prometheus.URL != "http://prom.example.invalid:9090" || !strings.HasSuffix(c.Prometheus.TokenFile, "/p.token") || strings.HasPrefix(c.Prometheus.TokenFile, "~") {
		t.Errorf("ok: %+v %v", c, err)
	}
	bad := writeFile(t, dir, "bad.json", `{"prometheus":{"url":"prom:9090"}}`, 0o600)
	if _, err := LoadConfig(bad); err == nil || !strings.Contains(err.Error(), "prometheus.url must start with") {
		t.Errorf("bad: %v", err)
	}
}
