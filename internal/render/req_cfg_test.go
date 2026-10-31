// SPDX-License-Identifier: GPL-2.0-only

package render

import (
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/plan"
)

func cfgRender(t *testing.T, example string, edit func(doc *config.Map)) *plan.Plan {
	t.Helper()
	doc, err := config.Load(filepath.Join("..", "..", "reference", "examples", example))
	if err != nil {
		t.Fatal(err)
	}
	if edit != nil {
		edit(doc.(*config.Map))
	}
	m, err := model.Resolve(doc)
	if err != nil {
		t.Fatal(err)
	}
	return Render(m)
}

func cfgAllFiles(p *plan.Plan) string {
	var b strings.Builder
	for _, f := range p.Files {
		b.WriteString(f.Content)
	}
	return b.String()
}

func cfgMap(t *testing.T, doc *config.Map, key string) *config.Map {
	t.Helper()
	v, ok := doc.Get(key)
	if !ok {
		nm := config.NewMap()
		doc.Set(key, nm)
		return nm
	}
	return v.(*config.Map)
}

// TestConfig_RLOG3_NflogRateAndGroup: nflog_rate defaults to 100 packets per second on the nflog copy of drops; 0 or an explicit null means no
// limit on that rule; nflog_group sets the group.
// R-LOG-3
func TestConfig_RLOG3_NflogRateAndGroup(t *testing.T) {
	cases := []struct {
		name    string
		mon     map[string]any
		want    string
		notWant string
	}{
		{"default", nil, `limit rate 100/second log prefix "dmz-drop: " group 1`, ""},
		{"zero is unlimited", map[string]any{"nflog_rate": int64(0)}, `log prefix "dmz-drop: " group 1`, "limit rate 100/second log prefix"},
		{"null is unlimited", map[string]any{"nflog_rate": nil}, `log prefix "dmz-drop: " group 1`, "limit rate 100/second log prefix"},
		{"rate 5 group 7", map[string]any{"nflog_rate": int64(5), "nflog_group": int64(7)}, `limit rate 5/second log prefix "dmz-drop: " group 7`, "group 1"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := cfgRender(t, "gateway-standalone.yml", func(doc *config.Map) {
				if c.mon == nil {
					return
				}
				mon := cfgMap(t, doc, "monitor")
				for _, k := range []string{"nflog_rate", "nflog_group"} {
					if v, ok := c.mon[k]; ok {
						mon.Set(k, v)
					}
				}
			})
			txt := cfgAllFiles(p)
			if !strings.Contains(txt, c.want) {
				t.Errorf("rendered files lack %q", c.want)
			}
			if c.notWant != "" && strings.Contains(txt, c.notWant) {
				t.Errorf("rendered files contain %q", c.notWant)
			}
			if strings.Contains(c.name, "unlimited") && strings.Contains(txt, "limit rate 0/second") {
				t.Error("a limit of 0 was rendered")
			}
		})
	}
}

// TestConfig_RCFG34_Retention: the query log retention is dns.log.retain if set, else the largest query_log_retain among zones with dns
// enabled and query_log true, else 14d (336 hours); it is rendered as MaxRetentionSec=<hours>h. Strings are hours: <n>d is n*24, <n>h is n.
// R-CFG-34
func TestConfig_RCFG34_Retention(t *testing.T) {
	const journal = "/etc/systemd/journald@dmz-dns.conf"
	// gateway-dns: dns.log.retain 7d, zone office has query_log on.
	cases := []struct {
		name string
		edit func(doc *config.Map)
		want string // MaxRetentionSec line, empty: no journal file
	}{
		{"dns.log.retain wins", nil, "MaxRetentionSec=168h"},
		{"hours form", func(doc *config.Map) { cfgMap(t, cfgMap(t, doc, "dns"), "log").Set("retain", "36h") }, "MaxRetentionSec=36h"},
		{"zone default 14d", func(doc *config.Map) { cfgMap(t, doc, "dns").Set("log", config.NewMap()) }, "MaxRetentionSec=336h"},
		{"largest zone retention", func(doc *config.Map) {
			dns := cfgMap(t, doc, "dns")
			dns.Set("log", config.NewMap())
			lans := mustLans(t, doc)
			z0 := lans[0].(*config.Map)
			cfgMap(t, z0, "dns").Set("query_log_retain", "48h")
			z1 := lans[1].(*config.Map)
			d1 := cfgMap(t, z1, "dns")
			d1.Set("query_log", true)
			d1.Set("query_log_retain", "3d")
		}, "MaxRetentionSec=72h"},
		{"a zone with dns off does not count", func(doc *config.Map) {
			dns := cfgMap(t, doc, "dns")
			dns.Set("log", config.NewMap())
			lans := mustLans(t, doc)
			cfgMap(t, lans[0].(*config.Map), "dns").Set("query_log_retain", "48h")
			d1 := cfgMap(t, lans[1].(*config.Map), "dns")
			d1.Set("enabled", false)
			d1.Set("query_log", true)
			d1.Set("query_log_retain", "30d")
		}, "MaxRetentionSec=48h"},
		{"query log off everywhere: no journal file", func(doc *config.Map) {
			cfgMap(t, doc, "dns").Set("log", config.NewMap())
			cfgMap(t, mustLans(t, doc)[0].(*config.Map), "dns").Set("query_log", false)
		}, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := cfgRender(t, "gateway-dns.yml", c.edit)
			f := p.File(journal)
			switch {
			case c.want == "" && f != nil:
				t.Errorf("unexpected %s:\n%s", journal, f.Content)
			case c.want != "" && f == nil:
				t.Fatalf("no %s", journal)
			case c.want != "" && !strings.Contains(f.Content, c.want+"\n"):
				t.Errorf("%s:\n%s\nwant %s", journal, f.Content, c.want)
			}
		})
	}
	// the hours conversion itself
	for in, want := range map[string]int{"1d": 24, "14d": 336, "48h": 48, "1h": 1} {
		if got := (model.Dns{QueryLogRetain: in}).RetainHours(); got != want {
			t.Errorf("RetainHours(%s) = %d, want %d", in, got, want)
		}
	}
}

func mustLans(t *testing.T, doc *config.Map) []any {
	t.Helper()
	v, _ := doc.Get("lan")
	l, ok := v.([]any)
	if !ok {
		t.Fatalf("lan is %T", v)
	}
	return l
}
