// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"
	"testing"
)

func uiFile(t *testing.T, n string) string {
	t.Helper()
	b, err := fs.ReadFile(UI(), n)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// R-API-37 (Q-WEB-19, owner 2026-12-30): the side navigation holds every group with its sub-tabs, in order, and each sub-tab has its panel; a
// sub-tab not built yet is marked todo and its panel says so. The Bento rail lists the same groups; #subtabs shows the open group's sub-tabs; the
// page head names the tab, its group and the box; the side looks' sheets have the narrow layout (only the groups in the side navigation, the
// strip of sub-tabs) and the bars that stay in view.
func TestUI_RAPI37_SideLayoutGroupsEveryTab(t *testing.T) {
	page, js := uiFile(t, "index.html"), uiFile(t, "app.js")

	start := strings.Index(page, `<nav id="tabs-side" class="dz-nav side"`)
	end := start + strings.Index(page[max(start, 0):], "</nav>")
	if start < 0 || end < start {
		t.Fatal(`no side navigation <nav id="tabs-side" class="dz-nav side">`)
	}
	nav := page[start:end]
	grpRe := regexp.MustCompile(`<div class="grp" data-group="([a-z]+)"><button class="gl dz-micro" data-group="([a-z]+)">([^<]+)</button>`)
	tabRe := regexp.MustCompile(`<button data-tab="([a-z]+)" class="dz-nav__item( todo)?"><span class="dz-nav__n">\d\d</span><span class="nl">([^<]+)</span></button>`)
	parts := grpRe.Split(nav, -1)
	names := grpRe.FindAllStringSubmatch(nav, -1)
	if len(parts) != len(names)+1 || strings.Contains(parts[0], "data-tab") {
		t.Fatal("a tab outside a group")
	}
	if n, m := strings.Count(nav, "data-tab="), len(tabRe.FindAllString(nav, -1)); n != m {
		t.Fatalf("%d tabs, %d in the item form (number, name)", n, m)
	}
	type tab struct {
		id, label string
		todo      bool
	}
	type group struct {
		id, label string
		tabs      []tab
	}
	var got []group
	for i, m := range names {
		if m[1] != m[2] {
			t.Errorf("group %s: its heading opens %s", m[1], m[2])
		}
		g := group{id: m[1], label: m[3]}
		for _, b := range tabRe.FindAllStringSubmatch(parts[i+1], -1) {
			g.tabs = append(g.tabs, tab{b[1], b[3], b[2] != ""})
		}
		got = append(got, g)
	}
	T := func(id, label string) tab { return tab{id, label, false} }
	todo := func(id, label string) tab { return tab{id, label, true} }
	want := []group{
		{"overview", "Overview", []tab{T("overview", "Overview")}},
		{"node", "Node", []tab{todo("links", "Links"), T("node", "Interfaces"), todo("zones", "Zones"), todo("routes", "Routes"), T("system", "System")}},
		{"firewall", "Firewall", []tab{T("between", "Zone Policies"), T("forwards", "Port Forwards"), todo("nat", "NAT Config"), todo("snat", "SNAT Config")}},
		{"devices", "Devices", []tab{T("devices", "Clients")}},
		{"integrations", "Integrations", []tab{T("names", "DNS Names"), T("ddns", "Dynamic DNS")}},
		{"vpn", "VPN", []tab{T("ipsec", "IPsec"), T("remote", "Remote Access"), T("wireguard", "Wireguard")}},
		{"advanced", "Advanced", []tab{T("advanced", "Configuration"), todo("sync", "Pair Sync"), todo("doctor", "Doctor")}},
	}
	if len(got) != len(want) {
		t.Fatalf("groups %v, want %d", got, len(want))
	}
	rail := regexp.MustCompile(`<button class="dz-rail__tab" data-group="([a-z]+)"><span class="dz-rail__n">\d\d</span><span>([^<]+)</span></button>`).FindAllStringSubmatch(page, -1)
	if len(rail) != len(want) {
		t.Errorf("the rail has %d groups, want %d", len(rail), len(want))
	}
	for i, w := range want {
		t.Run(w.label, func(t *testing.T) {
			if got[i].id != w.id || got[i].label != w.label {
				t.Fatalf("group %d is %s %q, want %s %q", i, got[i].id, got[i].label, w.id, w.label)
			}
			if fmt.Sprint(got[i].tabs) != fmt.Sprint(w.tabs) {
				t.Errorf("tabs %v, want %v", got[i].tabs, w.tabs)
			}
			if i < len(rail) && (rail[i][1] != w.id || rail[i][2] != w.label) {
				t.Errorf("rail button %d is %s %q", i, rail[i][1], rail[i][2])
			}
			for _, x := range w.tabs {
				panel := `<div class="panel" id="tab-` + x.id + `"`
				if x.todo {
					panel = `<div class="panel todo" id="tab-` + x.id + `" hidden>`
					at := strings.Index(page, panel)
					if at < 0 || !strings.Contains(page[at:at+strings.Index(page[at:], "</div>")], "<b>Not built yet.</b>") {
						t.Errorf("tab %s: no todo panel saying it is not built yet", x.id)
					}
					continue
				}
				if !strings.Contains(page, panel) {
					t.Errorf("no panel for tab %s", x.id)
				}
			}
		})
	}

	for _, c := range []struct{ name, in, has string }{
		{"the shield mark by the brand", page, `<div class="dz-nav__brand"><svg class="mark" viewBox="0 0 24 24" aria-hidden="true">`},
		{"the shield mark at the login", page, `<div class="brandrow"><svg class="mark" viewBox="0 0 24 24" aria-hidden="true">`},
		{"page head title", page, `<h1 class="dz-head__title" id="pagetitle">`},
		{"page head group", page, `<div class="dz-head__eyebrow" id="eyebrow">`},
		{"page head hostname", page, `<span id="host" class="dz-head__node">`},
		{"the sub-tab strip under the head", page, "</header>\n  <nav id=\"subtabs\" class=\"subtabs\" aria-label=\"In this group\" hidden></nav>"},
		{"groups read from the side navigation", js, `id: g.dataset.group, label: g.querySelector(".gl").textContent,`},
		{"the strip only for a group of more than one", js, `sub.hidden = g.tabs.length < 2;`},
		{"the group above the tab's name", js, `$("eyebrow").textContent = g.label === title ? "Network" : g.label;`},
		{"the address names the group and the tab", js, `const want = "#" + (g.tabs.length > 1 ? g.id + "/" : "") + t;`},
		{"a group opens on its last or first built sub-tab", js, `return lastSub[id] || (g.tabs.find(x => !x.todo) || g.tabs[0]).id;`},
		{"hostname from /v1/system", js, `$("host").textContent = v.hostname`},
		{"window title", js, `document.title = (v.hostname`},
		{"the narrow dmzd look shows only the groups", uiFile(t, "side.css"), `nav.side .dz-nav__item { display: none; }`},
		{"the narrow Classic look shows only the groups", uiFile(t, "classic.css"), `nav.side button[data-tab] { display:none; }`},
		{"the wide dmzd look lists the sub-tabs at the side", uiFile(t, "side.css"), `@media (min-width: 821px) { #subtabs { display: none; } }`},
		{"the wide Classic look lists the sub-tabs at the side", uiFile(t, "classic.css"), `@media (min-width:821px) { #subtabs { display:none; } }`},
		{"Bento's strip of sub-tabs", uiFile(t, "style.css"), `.subtab.on { background: var(--dz-ink); color: var(--dz-on-ink); }`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(c.in, c.has) {
				t.Errorf("missing %q", c.has)
			}
		})
	}
	for _, sheet := range []string{"side.css", "classic.css"} {
		css := uiFile(t, sheet)
		for _, re := range []*regexp.Regexp{regexp.MustCompile(`@media \(max-width:\s*820px\)`), regexp.MustCompile(`section\.dz-apply \{[^}]*position:\s*sticky`)} {
			if !re.MatchString(css) {
				t.Errorf("%s: no %s (the narrow layout, the bars in view)", sheet, re)
			}
		}
	}
}

// R-API-37: four looks over one page. Bento (the default), Bento lite and dmzd share the design system (tokens.css, dmzd-ui.css) and each has its layer
// (style.css, side.css); Classic is one sheet of its own; one look is loaded at a time, the browser keeps the choice, and no sheet loads anything
// from elsewhere (the bundled fonts of R-API-35 are files of this origin).
func TestUI_RAPI37_Looks(t *testing.T) {
	page, js := uiFile(t, "index.html"), uiFile(t, "app.js")
	for _, c := range []struct{ name, in, has string }{
		{"design tokens first", page, `<link rel="stylesheet" href="tokens.css" data-look="bento bento-lite dmzd">`},
		{"design components", page, `<link rel="stylesheet" href="dmzd-ui.css" data-look="bento bento-lite dmzd">`},
		{"Bento's layer, also Bento lite's", page, `<link rel="stylesheet" href="style.css" data-look="bento bento-lite">`},
		{"dmzd's layer off until chosen", page, `<link rel="stylesheet" href="side.css" data-look="dmzd" disabled>`},
		{"classic off until chosen", page, `<link rel="stylesheet" href="classic.css" data-look="classic" disabled>`},
		{"the choice, Bento first", page, `<select id="look"><option value="bento">Bento</option><option value="bento-lite">Bento lite</option><option value="dmzd">dmzd</option><option value="classic">Classic</option></select>`},
		{"Bento is the default", js, `if (!LOOKS.includes(l)) l = "bento";`},
		{"one look at a time", js, `k.disabled = !k.dataset.look.split(" ").includes(l)`},
		{"kept in the browser", js, `localStorage.setItem("dmzd.look", l)`},
		{"the swirl is Bento's, not Bento lite's", js, `look !== "bento" ||`},
		{"Bento lite has Bento's layout", js, `const bento = l === "bento" || l === "bento-lite";`},
		{"Bento lite holds still", js, `classList.toggle("dz-still", l === "bento-lite")`},
		{"nothing moves in Bento lite", uiFile(t, "style.css"), `.dz-still *, .dz-still *::before, .dz-still *::after { transition: none !important; animation: none !important;`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(c.in, c.has) {
				t.Errorf("missing %q", c.has)
			}
		})
	}
	// The stored look is applied after every top-level declaration: setLook shows the tab, which reads state declared further down, and a call
	// before it threw at load (a let read before its line), leaving the page on the login with an error.
	call := strings.Index(js, "\nsetLook((")
	decl := regexp.MustCompile(`(?m)^(let|const) `).FindAllStringIndex(js, -1)
	if call < 0 || len(decl) == 0 || call < decl[len(decl)-1][0] {
		t.Errorf("the first setLook call (%d) comes before the last top-level declaration (%d)", call, decl[len(decl)-1][0])
	}
	if strings.Index(page, `href="tokens.css"`) > strings.Index(page, `href="dmzd-ui.css"`) || strings.Index(page, `href="dmzd-ui.css"`) > strings.Index(page, `href="style.css"`) {
		t.Error("the dmzd sheets load tokens, then components, then the layer")
	}

	// The layer keeps the design's rules (as R-WEB-17's webbs layer): tokens only, square, no soft shadow. The QR code is the one exception.
	for _, sheet := range []string{"side.css"} { // style.css (Bento) is held to the design by TestUI_RAPI35_DesignSystemAndBento, its overlay shadow allowed
		layer := regexp.MustCompile(`(?m)^svg\.qr.*$`).ReplaceAllString(uiFile(t, sheet), "")
		for _, c := range []struct {
			what string
			re   *regexp.Regexp
		}{
			{"a raw color (use a --dz-* token)", regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(rgb|rgba|hsl|hsla|color-mix)\(|:\s*(white|black)\s*[;}]`)},
			{"a rounded corner (radius-0 is the only radius)", regexp.MustCompile(`border-radius:\s*[^v\s]`)},
			{"a circle", regexp.MustCompile(`50%`)},
			{"a soft shadow, blur or glow", regexp.MustCompile(`box-shadow|blur\(|text-shadow`)},
		} {
			if m := c.re.FindString(layer); m != "" {
				t.Errorf("%s has %s: %q", sheet, c.what, m)
			}
		}
	}
	for _, sheet := range []string{"side.css", "classic.css"} {
		if !strings.Contains(uiFile(t, sheet), "svg.mark path.cut") {
			t.Errorf("%s does not draw the shield mark's cross", sheet)
		}
	}
	if !strings.Contains(uiFile(t, "classic.css"), "@media (prefers-color-scheme: dark)") {
		t.Error("classic.css: no dark colours")
	}
	for _, sheet := range []string{"tokens.css", "dmzd-ui.css", "style.css", "side.css", "classic.css"} {
		css := regexp.MustCompile(`url\("fonts/[a-z0-9-]+\.woff2"\)`).ReplaceAllString(uiFile(t, sheet), "")
		for _, bad := range []string{"@import", "url(", "http:", "https:"} {
			if strings.Contains(css, bad) {
				t.Errorf("%s names %s: nothing from elsewhere (R-API-7)", sheet, bad)
			}
		}
	}
}

// R-API-35, R-API-37: the browser tab's icon is the brand's shield, a file of this origin, with no inline style (the page's CSP would refuse it when the icon is opened by itself).
func TestUI_RAPI35_TheShieldIsTheTabIcon(t *testing.T) {
	page, icon := uiFile(t, "index.html"), uiFile(t, "favicon.svg")
	if !strings.Contains(page, `<link rel="icon" type="image/svg+xml" href="favicon.svg">`) {
		t.Error("the page names no icon")
	}
	for _, d := range regexp.MustCompile(` d="([^"]+)"`).FindAllStringSubmatch(icon, -1) {
		if strings.Count(page, d[0]) != 2 { // by the brand and at the login
			t.Errorf("the icon's path %q is not the brand's", d[1])
		}
	}
	if strings.Contains(icon, "style") {
		t.Error("the icon has a style")
	}
}

// R-API-37 (Q-WEB-21 B): the page speaks of no home, on any box. No text or attribute of index.html and no string of app.js says "home"; only the
// code names stay: the element id homemsg and the API path /v1/home (and /v1/home/plan).
func TestUI_RAPI37_NoHomeWording(t *testing.T) {
	word := regexp.MustCompile(`(?i)home`)
	allowed := strings.NewReplacer("homemsg", "", "/v1/home", "")
	page := regexp.MustCompile(`(?s)<!--.*?-->`).ReplaceAllString(uiFile(t, "index.html"), "")
	for i, line := range strings.Split(page, "\n") {
		if word.MatchString(allowed.Replace(line)) {
			t.Errorf("index.html:%d says home: %s", i+1, strings.TrimSpace(line))
		}
	}
	// Comments are taken whole before strings, so a quote in a comment starts no string; a comment may speak of the home tabs (code names).
	tok := regexp.MustCompile("//[^\n]*|/\\*(?s:.*?)\\*/|\"(?:\\\\.|[^\"\\\\\n])*\"|'(?:\\\\.|[^'\\\\\n])*'|`(?:\\\\.|[^`\\\\])*`")
	js, n := uiFile(t, "app.js"), 0
	for _, m := range tok.FindAllString(js, -1) {
		if strings.HasPrefix(m, "//") || strings.HasPrefix(m, "/*") {
			continue
		}
		n++
		if word.MatchString(allowed.Replace(m)) {
			t.Errorf("app.js string says home: %s", m)
		}
	}
	if n < 500 {
		t.Fatalf("only %d strings found in app.js: the scan is broken", n)
	}
}
