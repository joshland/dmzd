// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"io/fs"
	"os"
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

// R-API-35 (Q-WEB-19): the side navigation groups every tab by area, in order, and each tab has its panel; the page head names the tab, its
// group and the box; the stylesheets have the narrow layout and the bars that stay in view.
func TestUI_RAPI35_LayoutGroupsEveryTab(t *testing.T) {
	page, js := uiFile(t, "index.html"), uiFile(t, "app.js")

	start := strings.Index(page, `<nav id="tabs" class="dz-nav side"`)
	end := strings.Index(page, "</nav>")
	if start < 0 || end < start {
		t.Fatal(`no side navigation <nav id="tabs" class="dz-nav side">`)
	}
	nav := page[start:end]
	grpRe := regexp.MustCompile(`<div class="grp"><span class="gl dz-micro">([^<]+)</span>`)
	tabRe := regexp.MustCompile(`<button data-tab="([a-z]+)" class="dz-nav__item"><span class="dz-nav__n">\d\d</span><span class="nl">[^<]+</span></button>`)
	parts := grpRe.Split(nav, -1)
	names := grpRe.FindAllStringSubmatch(nav, -1)
	if len(parts) != len(names)+1 || strings.Contains(parts[0], "data-tab") {
		t.Fatal("a tab outside a group")
	}
	if n, m := strings.Count(nav, "data-tab="), len(tabRe.FindAllString(nav, -1)); n != m {
		t.Fatalf("%d tabs, %d in the item form (number, name)", n, m)
	}
	var groups []string
	tabsOf := map[string][]string{}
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
		{"the shield mark by the brand", page, `<div class="dz-nav__brand"><svg class="mark" viewBox="0 0 24 24" aria-hidden="true">`},
		{"the shield mark at the login", page, `<div class="brandrow"><svg class="mark" viewBox="0 0 24 24" aria-hidden="true">`},
		{"page head title", page, `<h1 id="ptitle" class="dz-head__title">`},
		{"page head group", page, `<div id="peyebrow" class="dz-eyebrow">`},
		{"page head hostname", page, `<span id="host" class="dz-head__node">`},
		{"title follows the tab", js, `$("ptitle").textContent = b.querySelector(".nl").textContent`},
		{"group follows the tab", js, `$("peyebrow").textContent = b.closest(".grp").querySelector(".gl").textContent`},
		{"hostname from /v1/system", js, `$("host").textContent = v.hostname`},
		{"window title", js, `document.title = (v.hostname`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(c.in, c.has) {
				t.Errorf("missing %q", c.has)
			}
		})
	}
	for _, sheet := range []string{"style.css", "classic.css"} {
		css := uiFile(t, sheet)
		for _, re := range []*regexp.Regexp{regexp.MustCompile(`@media \(max-width:\s*820px\)`), regexp.MustCompile(`\.bar \{[^}]*position:\s*sticky`)} {
			if !re.MatchString(css) {
				t.Errorf("%s: no %s (the narrow layout, the bars in view)", sheet, re)
			}
		}
	}
}

// R-API-35 (Q-WEB-19): the dmzd look is the design system of dmzd-webbs (the same files, byte for byte) and a layer that keeps the design's rules;
// the classic look is one sheet of its own; one look is loaded at a time and the browser keeps the choice; no sheet loads anything from elsewhere.
func TestUI_RAPI35_TheDmzdDesignAndTheClassicLook(t *testing.T) {
	page, js := uiFile(t, "index.html"), uiFile(t, "app.js")
	for _, n := range []string{"tokens.css", "dmzd-ui.css"} {
		t.Run("same design as webbs: "+n, func(t *testing.T) {
			webbs, err := os.ReadFile("../webbs/ui/" + n)
			if err != nil {
				t.Fatal(err)
			}
			if uiFile(t, n) != string(webbs) {
				t.Errorf("internal/api/ui/%s differs from internal/webbs/ui/%s: copy the design files together", n, n)
			}
		})
	}
	for _, c := range []struct{ name, in, has string }{
		{"dmzd tokens first", page, `<link rel="stylesheet" href="tokens.css" data-look="dmzd">`},
		{"dmzd components", page, `<link rel="stylesheet" href="dmzd-ui.css" data-look="dmzd">`},
		{"dmzd layer", page, `<link rel="stylesheet" href="style.css" data-look="dmzd">`},
		{"classic off until chosen", page, `<link rel="stylesheet" href="classic.css" data-look="classic" disabled>`},
		{"the choice", page, `<select id="look"><option value="dmzd">dmzd</option><option value="classic">Classic</option></select>`},
		{"one look at a time", js, `k.disabled = k.dataset.look !== l`},
		{"kept in the browser", js, `localStorage.setItem("dmzd-look", l)`},
		{"night when the system prefers dark", js, `document.documentElement.dataset.theme = darkMQ && darkMQ.matches ? "night" : "ice"`},
	} {
		t.Run(c.name, func(t *testing.T) {
			if !strings.Contains(c.in, c.has) {
				t.Errorf("missing %q", c.has)
			}
		})
	}
	if strings.Index(page, `href="tokens.css"`) > strings.Index(page, `href="dmzd-ui.css"`) || strings.Index(page, `href="dmzd-ui.css"`) > strings.Index(page, `href="style.css"`) {
		t.Error("the dmzd sheets load tokens, then components, then the layer")
	}

	// The layer keeps the design's rules (as R-WEB-17's webbs layer): tokens only, square, no soft shadow. The QR code is the one exception.
	layer := regexp.MustCompile(`(?m)^svg\.qr.*$`).ReplaceAllString(uiFile(t, "style.css"), "")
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
			t.Errorf("style.css has %s: %q", c.what, m)
		}
	}
	for _, sheet := range []string{"style.css", "classic.css"} {
		if !strings.Contains(uiFile(t, sheet), "svg.mark path.cut") {
			t.Errorf("%s does not draw the shield mark's cross", sheet)
		}
	}
	if !strings.Contains(uiFile(t, "classic.css"), "@media (prefers-color-scheme: dark)") {
		t.Error("classic.css: no dark colours")
	}
	for _, sheet := range []string{"tokens.css", "dmzd-ui.css", "style.css", "classic.css"} {
		css := uiFile(t, sheet)
		for _, bad := range []string{"@import", "url(", "http:", "https:", "@font-face"} {
			if strings.Contains(css, bad) {
				t.Errorf("%s names %s: nothing from elsewhere (R-API-7)", sheet, bad)
			}
		}
	}
}

// R-API-35: the browser tab's icon is the brand's shield, a file of this origin, with no inline style (the page's CSP would refuse it when the icon is opened by itself).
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
