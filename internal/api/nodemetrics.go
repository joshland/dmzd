// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// R-API-15 (Q-API-4): host metrics pass through dmzd. A Prometheus node exporter listens on 127.0.0.1 only; dmzd serves its output on
// the API listener behind the same TLS and token, as two fixed collector sets the request cannot change: a fast one for dmzd's own
// scrape interval and a slow one for error and problem counters. The firewall gains no port and Prometheus no second credential.

// NodeExporterURL is the exporter dmzd reads (the packaged drop-in binds it there).
const NodeExporterURL = "http://127.0.0.1:9100/metrics"

// NodeFast is the fast set: CPU, memory, swap, disk IO, load and pressure, interrupts and softirqs per CPU, NIC counters, filesystems.
var NodeFast = []string{"cpu", "meminfo", "vmstat", "diskstats", "loadavg", "pressure", "interrupts", "softirqs", "netdev", "filesystem", "stat"}

// NodeSlow is the problem set: NIC driver errors (ethtool), TCP and UDP drops and retransmits (netstat), per-CPU packet drops and squeezes
// (softnet), memory errors (edac), temperatures and fans (hwmon), the clock (timex).
var NodeSlow = []string{"ethtool", "netstat", "softnet", "edac", "hwmon", "timex"}

const nodeMaxBytes = 16 << 20 // an exporter's page is well under 1 MB; anything this large is not one

func (s *Service) nodeExporter() string {
	if s.NodeExporter != "" {
		return s.NodeExporter
	}
	return NodeExporterURL
}

// nodeMetrics fetches one collector set from the exporter.
func (s *Service) nodeMetrics(ctx context.Context, set []string) (string, []byte, error) {
	u, err := url.Parse(s.nodeExporter())
	if err != nil {
		return "", nil, err
	}
	q := url.Values{}
	for _, c := range set {
		q.Add("collect[]", c)
	}
	u.RawQuery = q.Encode()
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", nil, err
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != 200 {
		return "", nil, fmt.Errorf("the exporter answered %s", resp.Status)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, nodeMaxBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(b) > nodeMaxBytes {
		return "", nil, fmt.Errorf("the exporter's answer is larger than %d bytes", nodeMaxBytes)
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/plain") {
		ct = "text/plain; version=0.0.4; charset=utf-8"
	}
	return ct, b, nil
}

func nodeRoutes(mux *router, s *Service) {
	serve := func(set []string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			ct, b, err := s.nodeMetrics(r.Context(), set)
			if err != nil {
				http.Error(w, fmt.Sprintf("the node exporter at %s does not answer (%v): install prometheus-node-exporter and start it (the dmzd drop-in binds it to 127.0.0.1:9100); R-API-15\n", s.nodeExporter(), err), http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write(b)
		}
	}
	mux.HandleFunc("GET /metrics/node", serve(NodeFast))
	mux.HandleFunc("GET /metrics/node/slow", serve(NodeSlow))
}
