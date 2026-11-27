// SPDX-License-Identifier: GPL-2.0-only

package mcp

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// Observation tools (R-AI-9): read-only access to the box's metrics through dmzd's API, to the Prometheus that keeps their history and to the Grafana
// that draws them, for troubleshooting and tuning. They never change anything. Only dmzd, the configured Prometheus and Grafana URLs, and (for
// discovery) Prometheus's and Grafana's default ports on this machine's loopback are ever contacted.

var metricSets = map[string]string{"dmzd": "/metrics", "node": "/metrics/node", "node_slow": "/metrics/node/slow"}

// errorPreset matches the counters that count something going wrong: errors, drops, misses, failures, retransmits, squeezes, OOM kills, restarts.
var errorPreset = regexp.MustCompile(`(?i)(err|drop|discard|miss|fail|retrans|squeez|overrun|fifo|crc|timeout|oom|restart|reject|invalid|refused|lost|collision|abort)`)

// rateWait is the pause between the two readings of dmz_rates (tests shorten it).
var rateWait = time.After

var trafficPreset = regexp.MustCompile(`(bytes|packets|octets)(_total)?$`)

const maxOut = 60000 // characters of one tool answer

var observeTools = []*tool{
	{
		Name: "dmz_metrics",
		Description: "The box's metrics now, over dmzd's API (plan token): set dmzd (dmzd's own: links, conntrack, services and what each costs, HA, BGP, VPN, alerts, storage), " +
			"node (the host: CPU, memory, disks, interrupts, NICs) or node_slow (problem counters: NIC driver errors, TCP/UDP drops, softnet, ECC, temperatures). " +
			"Filter with match (a regular expression on the metric name) and label (one on the label text); nonzero drops zero samples. Read only. " +
			"For a rate, use dmz_rates (no Prometheus needed); for history, dmz_prom_range.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"set":     map[string]any{"type": "string", "enum": []string{"dmzd", "node", "node_slow"}, "description": "which metrics (default dmzd)"},
			"match":   map[string]any{"type": "string", "description": "regular expression on the metric name, e.g. 'drop|err' or '^dmz_unit_'"},
			"label":   map[string]any{"type": "string", "description": "regular expression on the labels, e.g. 'iface=\"wan0\"' or 'unit=\"kea'"},
			"nonzero": map[string]any{"type": "boolean", "description": "leave out samples whose value is 0"},
			"limit":   map[string]any{"type": "integer", "description": "at most this many samples (default 300, at most 3000)"},
		}, "additionalProperties": false},
		run: runMetrics,
	},
	{
		Name: "dmz_rates",
		Description: "Per-second rates of the box's counters, from two readings `seconds` apart over dmzd's API (plan token); no Prometheus needed. " +
			"preset errors (default: errors, drops, misses, failures, retransmits, squeezes, OOM kills, restarts), traffic (bytes and packets) or all; " +
			"match narrows by metric name. Only counters that moved are listed, fastest first, with the delta; a counter that went down was reset. " +
			"Use it when something looks like an error rate: it says which counter, on which interface, unit or CPU, and how fast. Read only.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"set":     map[string]any{"type": "string", "enum": []string{"dmzd", "node", "node_slow", "all"}, "description": "which metrics (default all: dmzd, node and node_slow)"},
			"preset":  map[string]any{"type": "string", "enum": []string{"errors", "traffic", "all"}, "description": "which counters (default errors)"},
			"match":   map[string]any{"type": "string", "description": "regular expression on the metric name (with the preset)"},
			"seconds": map[string]any{"type": "integer", "description": "seconds between the two readings, 5 to 120 (default 15)"},
			"limit":   map[string]any{"type": "integer", "description": "at most this many lines (default 100)"},
		}, "additionalProperties": false},
		run: runRates,
	},
	{
		Name:        "dmz_alerts",
		Description: "The alerts dmzd raises now and recently (GET /v1/alerts, plan token), each with its id, severity, subject and reason; the ids are in docs/admin/ALERT-CATALOGUE.md. Read only.",
		Schema:      map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		run:         runAlerts,
	},
	{
		Name: "dmz_observability",
		Description: "Where the box's metrics can be read and kept: whether dmzd's three metric sets answer (and why the host sets do not, when they do not), whether a Prometheus is " +
			"configured or found on this machine's loopback (port 9090) and which dmzd jobs and targets it scrapes, and whether Grafana answers (configured, or on loopback " +
			"port 3000) with its dmzd dashboards. Start here before dmz_prom_query or dmz_prom_range. Read only; scans no network.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{}, "additionalProperties": false},
		run:    runObservability,
	},
	{
		Name: "dmz_prom_query",
		Description: "One PromQL query at one moment (Prometheus's /api/v1/query), against the Prometheus of dmz_observability. Returns each series' labels and value. " +
			"The dmzd jobs are dmzd (dmz_* metrics), dmzd-node and dmzd-node-slow (node_*). Examples: topk(5, rate(dmz_link_rx_dropped_total[5m])), " +
			"sum by (unit) (rate(dmz_unit_cpu_user_seconds_total[5m])). Read only.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "the PromQL expression"},
			"ago":   map[string]any{"type": "string", "description": "evaluate this long ago instead of now, e.g. 2h or 1d"},
		}, "required": []string{"query"}, "additionalProperties": false},
		run: runPromQuery,
	},
	{
		Name: "dmz_prom_range",
		Description: "The history of a PromQL expression (Prometheus's /api/v1/query_range), summarised per series: min, average, max (and when), first, last, the change, " +
			"and a 24-step sparkline, so a trend, a spike or a step change shows without the raw points. since is how far back (default 6h, at most 31d), until how long ago " +
			"it ends (default now). Use rate()/increase() on counters. Read only.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"query": map[string]any{"type": "string", "description": "the PromQL expression"},
			"since": map[string]any{"type": "string", "description": "how far back, e.g. 30m, 6h, 7d (default 6h)"},
			"until": map[string]any{"type": "string", "description": "how long ago the window ends, e.g. 1h (default now)"},
			"step":  map[string]any{"type": "string", "description": "the resolution, e.g. 1m (default: the window divided into about 240 steps, at least 15s)"},
			"limit": map[string]any{"type": "integer", "description": "at most this many series (default 30)"},
		}, "required": []string{"query"}, "additionalProperties": false},
		run: runPromRange,
	},
	{
		Name: "dmz_grafana_links",
		Description: "Links to the dmzd Grafana dashboards for a time window and node: system (services, host, storage on one page), host, overview, routing, ha-time. " +
			"Needs grafana.url in the dmz-mcp config. Changes nothing.",
		Schema: map[string]any{"type": "object", "properties": map[string]any{
			"dashboard": map[string]any{"type": "string", "enum": []string{"system", "host", "overview", "routing", "ha-time", "all"}, "description": "which (default all)"},
			"instance":  map[string]any{"type": "string", "description": "the node's instance label, e.g. 192.168.1.1:8443 (default: all nodes)"},
			"since":     map[string]any{"type": "string", "description": "how far back, e.g. 6h (default 6h)"},
		}, "additionalProperties": false},
		run: runGrafanaLinks,
	},
}

func init() { allTools = append(allTools, observeTools...) }

func intArg(v *int, def, lo, hi int) int {
	if v == nil {
		return def
	}
	return max(lo, min(hi, *v))
}

// scrape reads one metric set from dmzd.
func (s *Server) scrape(ctx context.Context, set string) (*exposition, error) {
	p, ok := metricSets[set]
	if !ok {
		return nil, fmt.Errorf("set must be one of dmzd, node, node_slow")
	}
	b, err := s.api(ctx, http.MethodGet, p, "", nil, false)
	if err != nil {
		var ae *APIError
		if errors.As(err, &ae) && ae.Status == http.StatusServiceUnavailable {
			return nil, fmt.Errorf("the host metrics (%s) do not answer: %s", p, ae.Msg)
		}
		return nil, err
	}
	return parseExposition(string(b)), nil
}

func compile(what, expr string) (*regexp.Regexp, error) {
	if expr == "" {
		return nil, nil
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, fmt.Errorf("%s is not a regular expression: %v", what, err)
	}
	return re, nil
}

func fmtValue(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < 1e15 {
		return strconv.FormatFloat(v, 'f', 0, 64)
	}
	return strconv.FormatFloat(v, 'g', 6, 64)
}

func runMetrics(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Set, Match, Label string
		Nonzero           bool
		Limit             *int
	}
	if err := json.Unmarshal(orEmptyObject(raw), &a); err != nil {
		return "", fmt.Errorf("arguments: %w", err)
	}
	if a.Set == "" {
		a.Set = "dmzd"
	}
	mre, err := compile("match", a.Match)
	if err != nil {
		return "", err
	}
	lre, err := compile("label", a.Label)
	if err != nil {
		return "", err
	}
	e, err := s.scrape(ctx, a.Set)
	if err != nil {
		return "", err
	}
	limit := intArg(a.Limit, 300, 1, 3000)
	var b strings.Builder
	shown, matched := 0, 0
	lastFam := ""
	for _, x := range e.Samples {
		if mre != nil && !mre.MatchString(x.Name) || lre != nil && !lre.MatchString(x.Labels) || a.Nonzero && x.Value == 0 {
			continue
		}
		matched++
		if shown >= limit || b.Len() > maxOut {
			continue
		}
		if f := e.family(x.Name); f != lastFam {
			lastFam = f
			typ := e.Type[f]
			if typ == "" {
				typ = "untyped"
			}
			fmt.Fprintf(&b, "# %s (%s): %s\n", f, typ, e.Help[f])
		}
		fmt.Fprintf(&b, "%s%s %s\n", x.Name, x.Labels, fmtValue(x.Value))
		shown++
	}
	head := fmt.Sprintf("%s metrics (%s): %d samples, %d match, %d shown\n", a.Set, metricSets[a.Set], len(e.Samples), matched, shown)
	if shown < matched {
		head += "(more match: narrow match or label, or raise limit)\n"
	}
	return head + b.String(), nil
}

type rateRow struct {
	set, key string
	rate     float64
	delta    float64
	reset    bool
}

func runRates(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Set, Preset, Match string
		Seconds, Limit     *int
	}
	if err := json.Unmarshal(orEmptyObject(raw), &a); err != nil {
		return "", fmt.Errorf("arguments: %w", err)
	}
	sets := []string{"dmzd", "node", "node_slow"}
	if a.Set != "" && a.Set != "all" {
		if _, ok := metricSets[a.Set]; !ok {
			return "", errors.New("set must be one of dmzd, node, node_slow, all")
		}
		sets = []string{a.Set}
	}
	var pre *regexp.Regexp
	switch a.Preset {
	case "", "errors":
		pre, a.Preset = errorPreset, "errors"
	case "traffic":
		pre = trafficPreset
	case "all":
	default:
		return "", errors.New("preset must be errors, traffic or all")
	}
	mre, err := compile("match", a.Match)
	if err != nil {
		return "", err
	}
	secs := intArg(a.Seconds, 15, 5, 120)
	read := func() (map[string]*exposition, []string) {
		out, notes := map[string]*exposition{}, []string(nil)
		for _, set := range sets {
			e, err := s.scrape(ctx, set)
			if err != nil {
				notes = append(notes, fmt.Sprintf("%s: %v", set, err))
				continue
			}
			out[set] = e
		}
		return out, notes
	}
	first, notes := read()
	if len(first) == 0 {
		return "", errors.New(strings.Join(notes, "; "))
	}
	t0 := time.Now()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case <-rateWait(time.Duration(secs) * time.Second):
	}
	second, _ := read()
	dt := time.Since(t0).Seconds()
	var rows []rateRow
	checked := 0
	for set, e1 := range first {
		e2, ok := second[set]
		if !ok {
			continue
		}
		before := map[string]float64{}
		for _, x := range e1.Samples {
			before[x.Name+x.Labels] = x.Value
		}
		for _, x := range e2.Samples {
			if !e2.isCounter(x.Name) || pre != nil && !pre.MatchString(x.Name) || mre != nil && !mre.MatchString(x.Name) {
				continue
			}
			v0, ok := before[x.Name+x.Labels]
			if !ok {
				continue
			}
			checked++
			d := x.Value - v0
			switch {
			case d > 0:
				rows = append(rows, rateRow{set: set, key: x.Name + x.Labels, rate: d / dt, delta: d})
			case d < 0:
				rows = append(rows, rateRow{set: set, key: x.Name + x.Labels, reset: true})
			}
		}
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].rate != rows[j].rate {
			return rows[i].rate > rows[j].rate
		}
		return rows[i].key < rows[j].key
	})
	limit := intArg(a.Limit, 100, 1, 1000)
	var b strings.Builder
	fmt.Fprintf(&b, "%s counters over %.1f s (sets %s): %d checked, %d moved\n", a.Preset, dt, strings.Join(sets, ", "), checked, len(rows))
	for _, n := range notes {
		fmt.Fprintf(&b, "note: %s\n", n)
	}
	if len(rows) == 0 {
		b.WriteString("none moved: nothing of this kind is happening right now (for the past, use dmz_prom_range)\n")
	}
	b.WriteString("per second   delta        series\n")
	for i, r := range rows {
		if i >= limit || b.Len() > maxOut {
			fmt.Fprintf(&b, "... %d more\n", len(rows)-i)
			break
		}
		if r.reset {
			fmt.Fprintf(&b, "%-12s %-12s %s [%s]\n", "reset", "-", r.key, r.set)
			continue
		}
		fmt.Fprintf(&b, "%-12s %-12s %s [%s]\n", strconv.FormatFloat(r.rate, 'g', 4, 64), fmtValue(r.delta), r.key, r.set)
	}
	return b.String(), nil
}

func runAlerts(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	b, err := s.api(ctx, http.MethodGet, "/v1/alerts", "", nil, false)
	if err != nil {
		return "", err
	}
	return pretty(b), nil
}

func orEmptyObject(raw json.RawMessage) json.RawMessage {
	if len(strings.TrimSpace(string(raw))) == 0 {
		return json.RawMessage("{}")
	}
	return raw
}

// ---- Prometheus and Grafana ----

// loopbackPrometheus and loopbackGrafana are the only addresses discovery tries besides the configured ones.
var (
	loopbackPrometheus = "http://127.0.0.1:9090"
	loopbackGrafana    = "http://127.0.0.1:3000"
)

// endpointClient is an HTTP client for a Prometheus or Grafana: 20 s, the system trust store or the CA file, redirects not followed (the token
// must not travel).
func endpointClient(e *Endpoint) (*http.Client, error) {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if e != nil && e.CAFile != "" {
		pem, err := os.ReadFile(e.CAFile)
		if err != nil {
			return nil, fmt.Errorf("cannot read the CA file %s", e.CAFile)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("the CA file %s holds no PEM certificate", e.CAFile)
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &http.Client{Timeout: 20 * time.Second, Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// getJSON GETs base+path with the endpoint's token and decodes JSON into out. The error never carries the token.
func (s *Server) getJSON(ctx context.Context, e *Endpoint, base, path string, out any) error {
	cl, err := endpointClient(e)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
	if err != nil {
		return err
	}
	if e != nil && e.TokenFile != "" {
		tok, err := s.readToken(e.TokenFile, "token_file")
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	resp, err := cl.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return fmt.Errorf("cannot reach %s: %v", base, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		var pe struct{ Error string }
		if json.Unmarshal(b, &pe) == nil && pe.Error != "" {
			return fmt.Errorf("%s answered HTTP %d: %s", base, resp.StatusCode, pe.Error)
		}
		return fmt.Errorf("%s answered HTTP %d", base, resp.StatusCode)
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return fmt.Errorf("%s's answer is not JSON", base)
	}
	return nil
}

// prometheus is the configured Prometheus, or the one on loopback when it answers; "" and a reason when there is none.
func (s *Server) prometheus(ctx context.Context) (*Endpoint, string, string) {
	if e := s.cfg.Prometheus; e != nil && e.URL != "" {
		return e, e.URL, ""
	}
	if s.getJSON(ctx, nil, loopbackPrometheus, "/api/v1/status/buildinfo", nil) == nil {
		return nil, loopbackPrometheus, ""
	}
	return nil, "", "no Prometheus: none is configured (prometheus.url in the dmz-mcp config, docs/admin/MCP.md) and none answers on " + loopbackPrometheus
}

type promResult struct {
	Status string `json:"status"`
	Error  string `json:"error"`
	Data   struct {
		ResultType string `json:"resultType"`
		Result     []struct {
			Metric map[string]string `json:"metric"`
			Value  []any             `json:"value"`
			Values [][]any           `json:"values"`
		} `json:"result"`
	} `json:"data"`
}

func labelText(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	name := m["__name__"]
	for _, k := range keys {
		if k != "__name__" {
			parts = append(parts, k+"="+strconv.Quote(m[k]))
		}
	}
	return name + "{" + strings.Join(parts, ",") + "}"
}

func pointValue(p []any) (float64, float64, bool) {
	if len(p) != 2 {
		return 0, 0, false
	}
	ts, _ := p[0].(float64)
	vs, _ := p[1].(string)
	v, err := strconv.ParseFloat(vs, 64)
	return ts, v, err == nil
}

// parseAgo reads a Prometheus-style duration (30s, 5m, 6h, 7d, 2w); "" is 0.
func parseAgo(s string) (time.Duration, error) {
	if s == "" {
		return 0, nil
	}
	m := regexp.MustCompile(`^(\d+)(s|m|h|d|w)$`).FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return 0, fmt.Errorf("%q is not a duration like 30m, 6h or 7d", s)
	}
	n, _ := strconv.Atoi(m[1])
	unit := map[string]time.Duration{"s": time.Second, "m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[2]]
	return time.Duration(n) * unit, nil
}

func (s *Server) promGet(ctx context.Context, path string, q url.Values) (*promResult, string, error) {
	e, base, why := s.prometheus(ctx)
	if base == "" {
		return nil, "", errors.New(why)
	}
	var r promResult
	if err := s.getJSON(ctx, e, base, path+"?"+q.Encode(), &r); err != nil {
		return nil, base, err
	}
	if r.Status != "success" {
		return nil, base, fmt.Errorf("the query failed in Prometheus: %s", r.Error)
	}
	return &r, base, nil
}

func runPromQuery(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct{ Query, Ago string }
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Query) == "" {
		return "", errors.New("give query (a PromQL expression)")
	}
	ago, err := parseAgo(a.Ago)
	if err != nil {
		return "", err
	}
	at := time.Now().Add(-ago)
	r, base, err := s.promGet(ctx, "/api/v1/query", url.Values{"query": {a.Query}, "time": {strconv.FormatInt(at.Unix(), 10)}})
	if err != nil {
		return "", err
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s at %s (%s): %d series, %s\n", a.Query, at.UTC().Format(time.RFC3339), base, len(r.Data.Result), r.Data.ResultType)
	for i, x := range r.Data.Result {
		if i >= 200 || b.Len() > maxOut {
			fmt.Fprintf(&b, "... %d more series\n", len(r.Data.Result)-i)
			break
		}
		if _, v, ok := pointValue(x.Value); ok {
			fmt.Fprintf(&b, "%s %s\n", labelText(x.Metric), fmtValue(v))
		} else if len(x.Values) > 0 {
			_, v, _ := pointValue(x.Values[len(x.Values)-1])
			fmt.Fprintf(&b, "%s %d points, last %s\n", labelText(x.Metric), len(x.Values), fmtValue(v))
		}
	}
	return b.String(), nil
}

var sparks = []rune("▁▂▃▄▅▆▇█")

// sparkline draws vs in at most 24 cells (each the mean of its share of the points), scaled between lo and hi.
func sparkline(vs []float64, lo, hi float64) string {
	if len(vs) == 0 {
		return ""
	}
	n := min(24, len(vs))
	var b strings.Builder
	for i := 0; i < n; i++ {
		a, z := i*len(vs)/n, (i+1)*len(vs)/n
		sum := 0.0
		for _, v := range vs[a:z] {
			sum += v
		}
		m := sum / float64(z-a)
		k := 0
		if hi > lo {
			k = int((m - lo) / (hi - lo) * float64(len(sparks)-1))
		}
		b.WriteRune(sparks[max(0, min(len(sparks)-1, k))])
	}
	return b.String()
}

func runPromRange(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct {
		Query, Since, Until, Step string
		Limit                     *int
	}
	if err := json.Unmarshal(raw, &a); err != nil || strings.TrimSpace(a.Query) == "" {
		return "", errors.New("give query (a PromQL expression)")
	}
	if a.Since == "" {
		a.Since = "6h"
	}
	since, err := parseAgo(a.Since)
	if err != nil {
		return "", err
	}
	until, err := parseAgo(a.Until)
	if err != nil {
		return "", err
	}
	if since <= until || since > 31*24*time.Hour {
		return "", errors.New("since must be longer ago than until, and at most 31d")
	}
	end := time.Now().Add(-until)
	start := time.Now().Add(-since)
	step := max(15*time.Second, (since-until)/240)
	if a.Step != "" {
		if step, err = parseAgo(a.Step); err != nil {
			return "", err
		}
		step = max(step, time.Second)
		if (since-until)/step > 11000 {
			return "", errors.New("the step is too small for the window (Prometheus allows 11000 points)")
		}
	}
	r, base, err := s.promGet(ctx, "/api/v1/query_range", url.Values{"query": {a.Query}, "start": {strconv.FormatInt(start.Unix(), 10)},
		"end": {strconv.FormatInt(end.Unix(), 10)}, "step": {strconv.FormatFloat(step.Seconds(), 'f', 0, 64)}})
	if err != nil {
		return "", err
	}
	limit := intArg(a.Limit, 30, 1, 200)
	var b strings.Builder
	fmt.Fprintf(&b, "%s from %s to %s, step %s (%s): %d series\n", a.Query, start.UTC().Format(time.RFC3339), end.UTC().Format(time.RFC3339), step, base, len(r.Data.Result))
	for i, x := range r.Data.Result {
		if i >= limit || b.Len() > maxOut {
			fmt.Fprintf(&b, "... %d more series (narrow the query, or raise limit)\n", len(r.Data.Result)-i)
			break
		}
		var vs []float64
		lo, hi, sum := math.Inf(1), math.Inf(-1), 0.0
		var hiAt float64
		for _, p := range x.Values {
			ts, v, ok := pointValue(p)
			if !ok || math.IsNaN(v) || math.IsInf(v, 0) {
				continue
			}
			vs = append(vs, v)
			sum += v
			lo = math.Min(lo, v)
			if v > hi {
				hi, hiAt = v, ts
			}
		}
		if len(vs) == 0 {
			fmt.Fprintf(&b, "\n%s: no points\n", labelText(x.Metric))
			continue
		}
		fmt.Fprintf(&b, "\n%s\n  min %s  avg %s  max %s (at %s)  first %s  last %s  change %s  points %d\n  %s\n",
			labelText(x.Metric), fmtValue(lo), fmtValue(sum/float64(len(vs))), fmtValue(hi), time.Unix(int64(hiAt), 0).UTC().Format("01-02 15:04Z"),
			fmtValue(vs[0]), fmtValue(vs[len(vs)-1]), fmtValue(vs[len(vs)-1]-vs[0]), len(vs), sparkline(vs, lo, hi))
	}
	return b.String(), nil
}

// grafanaDashboards are the shipped dashboards' uids (contrib/observability/grafana).
var grafanaDashboards = [][2]string{{"system", "dmzd-system"}, {"host", "dmzd-host"}, {"overview", "dmzd-overview"}, {"routing", "dmzd-routing"}, {"ha-time", "dmzd-ha-time"}}

func runGrafanaLinks(s *Server, ctx context.Context, raw json.RawMessage) (string, error) {
	var a struct{ Dashboard, Instance, Since string }
	if err := json.Unmarshal(orEmptyObject(raw), &a); err != nil {
		return "", fmt.Errorf("arguments: %w", err)
	}
	g := s.cfg.Grafana
	if g == nil || g.URL == "" {
		return "", errors.New("grafana.url is not set in the dmz-mcp config (docs/admin/MCP.md); the dashboards are contrib/observability/grafana/*.json")
	}
	if a.Since == "" {
		a.Since = "6h"
	}
	if _, err := parseAgo(a.Since); err != nil {
		return "", err
	}
	q := url.Values{"from": {"now-" + a.Since}, "to": {"now"}}
	if a.Instance != "" {
		q.Set("var-instance", a.Instance)
	}
	var b strings.Builder
	for _, d := range grafanaDashboards {
		if a.Dashboard != "" && a.Dashboard != "all" && a.Dashboard != d[0] {
			continue
		}
		fmt.Fprintf(&b, "%-9s %s/d/%s?%s\n", d[0], g.URL, d[1], q.Encode())
	}
	return b.String(), nil
}

func runObservability(s *Server, ctx context.Context, _ json.RawMessage) (string, error) {
	var b strings.Builder
	b.WriteString("dmzd metrics (over its API):\n")
	if NewClient(s.cfg) == nil {
		b.WriteString("  not configured: set url, socket or host in the dmz-mcp config (docs/admin/MCP.md)\n")
	} else {
		for _, set := range []string{"dmzd", "node", "node_slow"} {
			if e, err := s.scrape(ctx, set); err != nil {
				fmt.Fprintf(&b, "  %-9s %-19s NO: %v\n", set, metricSets[set], err)
			} else {
				fmt.Fprintf(&b, "  %-9s %-19s ok, %d samples\n", set, metricSets[set], len(e.Samples))
			}
		}
	}
	b.WriteString("Prometheus (history and trends):\n")
	e, base, why := s.prometheus(ctx)
	if base == "" {
		fmt.Fprintf(&b, "  %s\n  dmz_rates still gives rates now. To keep history: the scrape jobs are in contrib/observability/prometheus/dmzd.yml.\n", why)
	} else {
		src := "configured"
		if e == nil {
			src = "found on loopback"
		}
		fmt.Fprintf(&b, "  %s (%s)\n", base, src)
		var r promResult
		q := url.Values{"query": {`up{job=~"dmzd.*"}`}}
		if err := s.getJSON(ctx, e, base, "/api/v1/query?"+q.Encode(), &r); err != nil {
			fmt.Fprintf(&b, "  cannot query it: %v\n", err)
		} else if len(r.Data.Result) == 0 {
			b.WriteString("  it scrapes no dmzd job (dmzd, dmzd-node, dmzd-node-slow): add contrib/observability/prometheus/dmzd.yml's jobs\n")
		} else {
			for _, x := range r.Data.Result {
				_, v, _ := pointValue(x.Value)
				state := "up"
				if v != 1 {
					state = "DOWN"
				}
				fmt.Fprintf(&b, "  job %-15s instance %-22s %s\n", x.Metric["job"], x.Metric["instance"], state)
			}
		}
	}
	b.WriteString("Grafana (dashboards):\n")
	g := s.cfg.Grafana
	gbase := ""
	if g != nil && g.URL != "" {
		gbase = g.URL
	} else if s.getJSON(ctx, nil, loopbackGrafana, "/api/health", nil) == nil {
		gbase = loopbackGrafana
	}
	if gbase == "" {
		b.WriteString("  none configured (grafana.url) and none on " + loopbackGrafana + "; the dashboards are contrib/observability/grafana/*.json\n")
		return b.String(), nil
	}
	if err := s.getJSON(ctx, g, gbase, "/api/health", nil); err != nil {
		fmt.Fprintf(&b, "  %s: %v\n", gbase, err)
		return b.String(), nil
	}
	fmt.Fprintf(&b, "  %s answers\n", gbase)
	if g != nil && g.TokenFile != "" {
		var found []struct{ UID, Title string }
		if err := s.getJSON(ctx, g, gbase, "/api/search?tag=dmzd", &found); err != nil {
			fmt.Fprintf(&b, "  dashboards: %v\n", err)
		} else {
			have := map[string]bool{}
			for _, d := range found {
				have[d.UID] = true
				fmt.Fprintf(&b, "  dashboard %-14s %s\n", d.UID, d.Title)
			}
			for _, d := range grafanaDashboards {
				if !have[d[1]] {
					fmt.Fprintf(&b, "  dashboard %-14s not loaded (contrib/observability/grafana/%s.json)\n", d[1], d[1])
				}
			}
		}
	} else {
		b.WriteString("  (with grafana.token_file, a viewer token, the loaded dmzd dashboards are listed; dmz_grafana_links builds links)\n")
	}
	return b.String(), nil
}
