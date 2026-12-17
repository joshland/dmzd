// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

// R-API-35 (Q-WEB-19): the side navigation groups every tab by area, in order, and each tab has its panel; the top bar names the box; the
// stylesheet has the narrow layout, the dark colours and the bars that stay in view.
func TestUI_RAPI35_LayoutGroupsEveryTab(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page, css, js := read("index.html"), read("style.css"), read("app.js")

	start := strings.Index(page, `<nav id="tabs" class="side"`)
	end := strings.Index(page, "</nav>")
	if start < 0 || end < start {
		t.Fatal("no side navigation <nav id=\"tabs\" class=\"side\">")
	}
	nav := page[start:end]
	grpRe := regexp.MustCompile(`<div class="grp"><span class="gl">([^<]+)</span>`)
	tabRe := regexp.MustCompile(`<button data-tab="([a-z]+)">`)
	var groups []string
	tabsOf := map[string][]string{}
	parts := grpRe.Split(nav, -1)
	names := grpRe.FindAllStringSubmatch(nav, -1)
	if len(parts) != len(names)+1 || len(tabRe.FindAllString(parts[0], -1)) != 0 {
		t.Fatal("a tab outside a group")
	}
	for i, m := range names {
		groups = append(groups, m[1])
		for _, b := range tabRe.FindAllStringSubmatch(parts[i+1], -1) {
			tabsOf[m[1]] = append(tabsOf[m[1]], b[1])
		}
	}

	want := []struct {
		group string
		tabs  []string
	}{
		{"Status", []string{"overview"}},
		{"Firewall", []string{"forwards", "between"}},
		{"Network", []string{"devices", "names", "ddns"}},
		{"VPN", []string{"vpn"}},
		{"Box", []string{"node", "system", "advanced"}},
	}
	if len(groups) != len(want) {
		t.Fatalf("groups %v, want %d", groups, len(want))
	}
	for i, w := range want {
		t.Run(w.group, func(t *testing.T) {
			if groups[i] != w.group {
				t.Fatalf("group %d is %q, want %q", i, groups[i], w.group)
			}
			if strings.Join(tabsOf[w.group], ",") != strings.Join(w.tabs, ",") {
				t.Errorf("tabs %v, want %v", tabsOf[w.group], w.tabs)
			}
			for _, tab := range w.tabs {
				if !strings.Contains(page, `class="panel" id="tab-`+tab+`"`) {
					t.Errorf("no panel for tab %s", tab)
				}
			}
		})
	}

	for _, c := range []struct{ name, in, has string }{
		{"top bar hostname", page, `<span id="host" class="host">`},
		{"content heading", page, `<h1 id="ptitle" class="ptitle">`},
		{"heading follows the tab", js, `$("ptitle").textContent = b.textContent`},
		{"hostname from /v1/system", js, `$("host").textContent = v.hostname`},
		{"window title", js, `document.title = (v.hostname`},
		{"narrow layout", css, "@media (max-width:820px)"},
		{"dark colours", css, "@media (prefers-color-scheme: dark)"},
		{"bars stay in view", css, ".bar { position:sticky;"},
		{"no asset from elsewhere", css, ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			if c.name == "no asset from elsewhere" {
				for _, bad := range []string{"@import", "url(", "http:", "https:"} {
					if strings.Contains(css, bad) {
						t.Errorf("style.css names %s", bad)
					}
				}
				return
			}
			if !strings.Contains(c.in, c.has) {
				t.Errorf("missing %q", c.has)
			}
		})
	}
}
