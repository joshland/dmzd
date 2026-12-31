// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"io/fs"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"strings"
	"testing"
)

// TestUI_RAPI35_DesignSystemAndBento: the page loads the dmzd design system (tokens, then its components, then the page's layer), every sheet is served
// under the page's CSP, the layer stays square, flat and on the design's tokens, the navigation is the top rail and the Overview is a bento whose layout
// follows the width of its container.
func TestUI_RAPI35_DesignSystemAndBento(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	page, layer, ds, tokens, js := read("index.html"), read("style.css"), read("dmzd-ui.css"), read("tokens.css"), read("app.js")

	// the sheets, in order: tokens, the design system's components, the page's layer
	i, j, k := strings.Index(page, `href="tokens.css"`), strings.Index(page, `href="dmzd-ui.css"`), strings.Index(page, `href="style.css"`)
	if i < 0 || j < 0 || k < 0 || !(i < j && j < k) {
		t.Errorf("the page must link tokens.css, dmzd-ui.css and style.css in that order: %d %d %d", i, j, k)
	}
	h, _, _ := authChain(t)
	for _, p := range []string{"/ui/tokens.css", "/ui/dmzd-ui.css", "/ui/style.css"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", p, nil))
		if rec.Code != 200 || !strings.Contains(rec.Header().Get("Content-Type"), "text/css") {
			t.Errorf("%s: %d %q", p, rec.Code, rec.Header().Get("Content-Type"))
		}
	}

	// the fonts: bundled, served from the box, allowed by the CSP and named by the tokens
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/", nil))
	if csp := rec.Header().Get("Content-Security-Policy"); !strings.Contains(csp, "font-src 'self'") {
		t.Errorf("the CSP does not allow the bundled fonts: %q", csp)
	}
	for _, f := range []string{"saira-latin-500-normal", "barlow-latin-400-normal", "barlow-latin-700-normal", "jetbrains-mono-latin-400-normal"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "/ui/fonts/"+f+".woff2", nil))
		if rec.Code != 200 || !strings.HasPrefix(rec.Body.String(), "wOF2") {
			t.Errorf("font %s: %d", f, rec.Code)
		}
		if !strings.Contains(tokens, `url("fonts/`+f+`.woff2")`) {
			t.Errorf("tokens.css has no @font-face for %s", f)
		}
	}
	for _, lic := range []string{"OFL-saira.txt", "OFL-barlow.txt", "OFL-jetbrains-mono.txt"} {
		if _, err := fs.Stat(UI(), "fonts/"+lic); err != nil {
			t.Errorf("the font licence %s is not shipped: %v", lic, err)
		}
	}

	// the tokens: both themes, and Night for a browser that prefers dark
	for _, want := range []string{"--dz-paper: #d3ebee", `[data-theme="night"]`, "prefers-color-scheme: dark", "--dz-signal: #f8f82c"} {
		if !strings.Contains(tokens, want) {
			t.Errorf("tokens.css lacks %q", want)
		}
	}
	// the design system's components carry the bento: a container the layout queries, the rail, the tiles
	for _, want := range []string{"container: app / inline-size", "@container app (max-width: 999px)", "@container app (max-width: 639px)", ".dz-rail", ".dz-bento", ".dz-tile", ".dz-cells", ".dz-status"} {
		if !strings.Contains(ds, want) {
			t.Errorf("dmzd-ui.css lacks %q", want)
		}
	}

	// the layer: square, flat, the design's colors only (the QR code's two fixed colors are the one exception)
	for _, line := range strings.Split(layer, "\n") {
		if m := regexp.MustCompile(`border-radius:\s*([^;]+);`).FindStringSubmatch(line); m != nil && strings.TrimSpace(m[1]) != "0" {
			t.Errorf("style.css rounds a corner: %s", line)
		}
		if m := regexp.MustCompile(`box-shadow:\s*([^;]+);`).FindStringSubmatch(line); m != nil && strings.TrimSpace(m[1]) != "var(--shadow-overlay)" {
			t.Errorf("style.css casts a soft shadow: %s", line)
		}
		if strings.Contains(line, "gradient(") {
			t.Errorf("style.css paints a gradient: %s", line)
		}
		if regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b`).MatchString(line) && !strings.HasPrefix(line, "svg.qr") {
			t.Errorf("style.css names a raw color outside the design's tokens: %s", line)
		}
	}

	// the navigation is the top rail; the Overview is a bento with the status block first and real tiles
	if !strings.Contains(page, `class="dz-app"`) || !strings.Contains(page, `class="dz-rail"`) || !strings.Contains(page, `id="tabs" class="dz-rail__tabs"`) {
		t.Errorf("the page must be a dz-app with the dz-rail top rail")
	}
	ov := page[strings.Index(page, `id="tab-overview"`):]
	ov = ov[:strings.Index(ov, `id="tab-forwards"`)]
	if !strings.Contains(ov, `class="dz-bento"`) {
		t.Fatalf("the Overview is not a bento")
	}
	last := -1
	for _, tile := range []string{"status", "node", "scans", "inet", "svc", "traf", "act", "devs", "box", "ticket"} {
		at := strings.Index(ov, `data-tile="`+tile+`"`)
		if at < 0 {
			t.Errorf("the Overview has no %s tile", tile)
			continue
		}
		if at < last {
			t.Errorf("the %s tile is out of reading order", tile)
		}
		last = at
	}
	if strings.Count(ov, `class="dz-status"`) != 1 {
		t.Errorf("the Overview must have exactly one status block")
	}
	// the script styles through classes and the CSS object model, never a style attribute (the CSP has no unsafe-inline)
	if strings.Contains(js, `setAttribute("style"`) || regexp.MustCompile(`\{\s*style:`).MatchString(js) {
		t.Errorf("app.js sets a style attribute")
	}
	// the yellow band and the status block follow the pending apply
	for _, want := range []string{`classList.toggle("dz-app--band"`, `"dz-status" + (kind ? " dz-status--" + kind : "")`, `setAttribute("aria-current", "page")`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
}

// TestUI_RAPI36_TabSwirl: the tab change animates with the Web Animations API only (no inline style for the CSP), honours the
// browser's reduced-motion setting, sets the tab's state (aria-current, the hash) before the effect starts, and builds the
// title's letters from text, never markup.
func TestUI_RAPI36_TabSwirl(t *testing.T) {
	b, err := fs.ReadFile(UI(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, want := range []string{`matchMedia("(prefers-reduced-motion: reduce)")`, "reducedMotion.matches", ".animate(", "s.textContent = ch"} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	for _, bad := range []string{`setAttribute("style"`, ".style.", ".cssText"} {
		if strings.Contains(js, bad) {
			t.Errorf("app.js sets an inline style (%s); the CSP allows none, use element.animate", bad)
		}
	}
	i := strings.Index(js, "function showTab(")
	if i < 0 {
		t.Fatal("no showTab")
	}
	body := js[i:]
	body = body[:strings.Index(body, "\n}\n")]
	aria, hash, swirl := strings.Index(body, `setAttribute("aria-current"`), strings.Index(body, "history.replaceState"), strings.Index(body, "swirlTo(")
	if aria < 0 || hash < 0 || swirl < 0 || aria > swirl || hash > swirl {
		t.Errorf("showTab must set aria-current (%d) and the hash (%d) before the effect (%d)", aria, hash, swirl)
	}
	css, err := fs.ReadFile(UI(), "style.css")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(css), ".swirl-ch") {
		t.Error("style.css must make the title's letters inline blocks (.swirl-ch) so each can turn")
	}
}

// R-API-35, R-DHCP-10, R-DHCP-13: the Overview gives each subnet a zone serves through a relay its own row under the zone, marked as served through
// the relay (it is no zone of the box), and counts a reservation in the subnet that holds its address, as Kea places it; the zone's own row has the
// rest. A pair node with a relayed office network once showed one row, its own range, and every reservation under it. On a pair the zone's row
// shows the shared address (R-HA-19) and this node's own beside it. The port forwards are counted by host, a port forwarded for tcp and for udp
// once (a production pair's 21 forwards were 12 ports). The helpers and the row builder run under node when it is installed; the source check
// runs always.
func TestUI_RAPI35_RelaySubnetsAreRowsOfTheNetworks(t *testing.T) {
	b, err := fs.ReadFile(UI(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, want := range []string{"d.relay_subnets", "inNet4(x.ip, net4(r.subnet))", "↳ served through ", "zoneVIP(n, home.networks.indexOf(n))"} {
		if !strings.Contains(js, want) {
			t.Errorf("renderOverview lacks %q", want)
		}
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: the rows are checked from the source only")
	}
	from, to := strings.Index(js, "function ip4("), strings.Index(js, "\n  show(\"ovnets\"")
	if from < 0 || to < from {
		t.Fatal("the overview's helpers or row builder moved: update this test")
	}
	script := `
const h = (tag, attrs, ...kids) => ({ tag, kids: kids.flat(Infinity).filter(k => k !== null && k !== undefined) });
const text = n => typeof n === "string" ? n : n.kids.map(text).join("");
const home = { networks: [{ name: "lan0", address: "10.76.2.6/24" }] };
const orig = { "lan[lan0].dhcp": { enabled: true, range: "10.76.2.100 - 10.76.2.230",
  relay_subnets: [{ subnet: "10.12.1.0/24", range: "10.12.1.100 - 10.12.1.200", via: "10.76.2.9" }],
  reservations: [{ ip: "10.76.2.20" }, { ip: "10.12.1.148" }, { ip: "10.12.1.151" }, { ip: "10.12.1.49" }] },
  "ha.vip": { lan: "10.76.2.5/24" } };
` + js[from:to] + `
  const g = fwGroups([{ proto: "tcp", port: 80, to: "10.12.1.10" }, { proto: "udp", port: 80, to: "10.12.1.10" }, { proto: "tcp", port: 443, to: "10.12.1.10" },
    { proto: "tcp", port: 22, to: "10.12.1.9" }]);
  console.log(JSON.stringify({ rows: rows.map(r => r.kids.map(text)), fixed, dhcpNets, ports: g.ports, hosts: g.groups.map(x => x.to + " " + x.ports.map(p => p.p + "/" + p.protos).join(",")) }));
}
renderOverview();
`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var got struct {
		Rows     [][]string `json:"rows"`
		Fixed    int        `json:"fixed"`
		DhcpNets int        `json:"dhcpNets"`
		Ports    int        `json:"ports"`
		Hosts    []string   `json:"hosts"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	want := [][]string{{"lan0", "10.76.2.5/24 10.76.2.6", "10.76.2.100 - 10.76.2.230", "1"}, {"↳ served through 10.76.2.9", "10.12.1.0/24", "10.12.1.100 - 10.12.1.200", "3"}}
	if len(got.Rows) != len(want) {
		t.Fatalf("rows %q, want %q", got.Rows, want)
	}
	for i := range want {
		if strings.Join(got.Rows[i], "|") != strings.Join(want[i], "|") {
			t.Errorf("row %d = %q, want %q", i, got.Rows[i], want[i])
		}
	}
	if got.Fixed != 4 || got.DhcpNets != 2 {
		t.Errorf("fixed %d on %d networks, want 4 on 2", got.Fixed, got.DhcpNets)
	}
	if hosts := strings.Join(got.Hosts, " | "); got.Ports != 3 || hosts != "10.12.1.9 22/tcp | 10.12.1.10 80/tcp+udp,443/tcp" {
		t.Errorf("forwards: %d ports, %s; want 3 ports, 10.12.1.9 22/tcp | 10.12.1.10 80/tcp+udp,443/tcp", got.Ports, hosts)
	}
}

// TestUI_RAPI26_ZonesNotNetworks (Q-WEB-20 point 1): the tab that edits firewall.zones, and the Overview's tiles that are per zone, say zones as the
// configuration does; "Between networks" is gone from the page.
func TestUI_RAPI26_ZonesNotNetworks(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html, js := read("index.html"), read("app.js")
	cases := []struct {
		file, text, want string
		count            int
	}{
		{"index.html", html, `<span class="nl">Zone Policies</span></button>`, 1},      // Firewall → Zone Policies (R-API-37)
		{"index.html", html, `<span class="nl">Zones</span></button>`, 1},              // Node → Zones (R-API-37)
		{"index.html", html, `<h2>Between zones</h2>`, 1},                              // the tab's heading
		{"index.html", html, `<h2 class="dz-tile__title">Zones</h2>`, 1},               // the Overview's table tile
		{"index.html", html, `<h2 class="dz-tile__title">Traffic by zone</h2>`, 1},     // the Overview's traffic tile
		{"index.html", html, `<div class="dz-tile__label">Zones on</div>`, 1},          // the node tile
		{"app.js", js, `"firewall.zones": "Zones"`, 1},                                 // the name of a pending change
		{"app.js", js, `["Zone", "Address", "DHCP range", "Fixed"]`, 1},                // the Overview's table head
		{"app.js", js, `h("h2", {}, "Zone " + n.name + " "`, 1},                        // the Devices tab, one section per zone
		{"app.js", js, `h("h3", {}, "Devices with fixed addresses (DHCP leases)")`, 1}, // owner, 2026-12-30: say they are DHCP leases
		{"index.html", html, "Between networks", 0},
		{"app.js", js, "Between networks", 0},
		{"index.html", html, "Traffic by network", 0},
	}
	for _, c := range cases {
		if got := strings.Count(c.text, c.want); got != c.count {
			t.Errorf("%s: %q occurs %d times, want %d", c.file, c.want, got, c.count)
		}
	}
}

// TestUI_RAPI27_InternetSideByTheField (report-163, dmzd #4): the Overview tells the internet side by each zone's `internet` field, not by the name
// wan, so an uplink's traffic is counted into the home the way the WAN's is, named by its interface, and added to "Internet now"; with uplinks the
// tile names the members that carry new connections from GET /v1/uplinks.
func TestUI_RAPI27_InternetSideByTheField(t *testing.T) {
	b, err := fs.ReadFile(UI(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	cases := []struct {
		want  string
		count int
	}{
		{`const inet = !!z.internet;`, 1},                // the internet side is the field
		{`"Internet (" + z.iface + ")"`, 1},              // more than one: each by its interface
		{`inet.reduce((a, r) => a + (r[k] || 0), 0)`, 1}, // "Internet now" is the sum
		{`await api("GET", "/v1/uplinks")`, 1},           // the members that carry new connections
		{`z.zone === "wan"`, 0},                          // never by the name
	}
	for _, c := range cases {
		if got := strings.Count(js, c.want); got != c.count {
			t.Errorf("app.js: %q occurs %d times, want %d", c.want, got, c.count)
		}
	}
}

// TestUI_RFW57_RulesByInterface (R-FW-57, R-FW-60, Q-FW-21): the Zones tab shows one list per interface from GET /v1/firewall/rules, names a zone
// by its name, and changes a user rule only by its id through POST /v1/firewall/edit (add, change, move, delete), then the usual apply; the
// list is read again once the change is kept or undone. The between_zones switch of an earlier proposal is not there (it is a preset row).
// TestUI_RFW58_ExpandButton: a zone's local_ports rows and its lan_to_local dns row carry Expand, which reviews POST /v1/firewall/expand with
// the zone's name; no other preset does (the server refuses the rest, R-FW-58).
func TestUI_RFW58_ExpandButton(t *testing.T) {
	b, err := fs.ReadFile(UI(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, c := range []struct {
		want  string
		count int
	}{
		{`fwReview("/v1/firewall/expand", Object.assign({ base: fw.base }, req))`, 1},
		{`fwExpand({ key: ek, zone: l.zone })`, 1},
		{`if (l.kind !== "zone" || !l.zone) return "";`, 1},
		{`r.origin === "preset local_ports") return "local_ports"`, 1},
		{`r.origin === "preset lan_to_local: dns") return "lan_to_local"`, 1},
		{`return "wan_to_local"`, 0},
		{`r.summary ? r.summary + " " : ""`, 1},                    // the summary dmzctl prints, above the plan
		{`replaceChildren(...kids.flat(Infinity)`, 1},              // show(): the review's files are a list in a list: shown as files, not "[object HTMLDetailsElement]"
		{`for (const c of kids.flat(Infinity)) if (c !== null`, 1}, // h(): the same for an element's children (the forwards by host)
	} {
		if got := strings.Count(js, c.want); got != c.count {
			t.Errorf("app.js: %q occurs %d times, want %d", c.want, got, c.count)
		}
	}
}

func TestUI_RFW57_RulesByInterface(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html, js := read("index.html"), read("app.js")
	cases := []struct {
		file, text, want string
		count            int
	}{
		{"index.html", html, `<h2>Rules by interface</h2>`, 1},
		{"index.html", html, `<div id="fwlists">`, 1},
		{"app.js", js, `api("GET", "/v1/firewall/rules")`, 1},
		{"app.js", js, `fwReview("/v1/firewall/edit", Object.assign({ base: fw.base, kind: "rule" }, req))`, 1},
		{"app.js", js, `{ op: "add", value: v }`, 1},
		{"app.js", js, `op: "change", id: rule.id`, 1},
		{"app.js", js, `op: "move", id: r.id`, 1},
		{"app.js", js, `op: "delete", id: r.id`, 1},
		{"app.js", js, `l.kind === "zone" ? (l.zone || l.interface)`, 1}, // a zone by its name (Q-WEB-20 point 1)
		{"app.js", js, `refresh().then(fwAfter)`, 2},                     // kept or undone: the lists again
		{"app.js", js, `between_zones"`, 0},                              // no switch for it on the page
	}
	for _, c := range cases {
		if got := strings.Count(c.text, c.want); got != c.count {
			t.Errorf("%s: %q occurs %d times, want %d", c.file, c.want, got, c.count)
		}
	}
}

// TestUI_RAPI38_VPNSubTabs (Q-WEB-20 point 2, R-API-38, R-API-37): the VPN group has three sub-tabs, Remote Access, IPsec and WireGuard, each
// headed by what GET /v1/vpn/status sees now; the sites of each kind, and the form for a new one, are on that kind's sub-tab. A tunnel is named
// by its zone (its VPN namespace), never by a host-side link, and its policy is shown read only. The hub of tiles is gone.
func TestUI_RAPI38_VPNSubTabs(t *testing.T) {
	read := func(n string) string {
		b, err := fs.ReadFile(UI(), n)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	html, js := read("index.html"), read("app.js")
	cases := []struct {
		file, text, want string
		count            int
	}{
		{"index.html", html, `<div class="panel" id="tab-remote" hidden>`, 1},
		{"index.html", html, `<div class="panel" id="tab-ipsec" hidden>`, 1},
		{"index.html", html, `<div class="panel" id="tab-wireguard" hidden>`, 1},
		{"index.html", html, `<div id="vpnremote-now" class="mut">`, 1},
		{"index.html", html, `<div id="vpnsites-now-ipsec" class="mut">`, 1},
		{"index.html", html, `<div id="vpnsites-now-wireguard" class="mut">`, 1},
		{"index.html", html, `<div id="ed-sites-ipsec"></div>`, 1},
		{"index.html", html, `<div id="ed-sites-wireguard"></div>`, 1},
		{"index.html", html, `<div id="siteform-ipsec"></div>`, 1},
		{"index.html", html, `<div id="siteform-wireguard"></div>`, 1},
		{"index.html", html, `vpnhub`, 0},
		{"index.html", html, `data-vpnview`, 0},
		{"app.js", js, `renderSiteForm("wireguard"); renderSiteForm("ipsec");`, 1},
		{"app.js", js, `show("vpnsites-now-ipsec", ips.length ? siteTable(ips)`, 1},
		{"app.js", js, `show("vpnsites-now-wireguard", wgs.length ? siteTable(wgs)`, 1},
		{"app.js", js, `["remote", "ipsec", "wireguard"].includes(curTab)`, 1},
		{"app.js", js, `setVpnView`, 0},
		{"app.js", js, `api("GET", "/v1/vpn/status")`, 1},
		{"app.js", js, `cell(t.namespace)`, 1},   // a device's zone
		{"app.js", js, `cell(s.t.namespace)`, 2}, // a site's zone, WireGuard and IPsec
		{"app.js", js, `"Zone " + vpnZoneOf(t) + ": " + polText(t.policy)`, 1},
		{"app.js", js, `vh-`, 0},
		{"index.html", html, `Remote access (WireGuard)`, 0},
	}
	for _, c := range cases {
		if got := strings.Count(c.text, c.want); got != c.count {
			t.Errorf("%s: %q occurs %d times, want %d", c.file, c.want, got, c.count)
		}
	}
}

// TestUI_RAPI35_PairNodeSaysWhatItDoes: the node tile's Mode on a pair names the role and active, standby or held (R-API-17, R-HA-59), the
// status block says Held as information (Q-HA-60), the VIP editor writes no "null" for a pair with one zone, and a port forward's wan_ip offers
// the box's fixed internet addresses and the WAN's and uplinks' addresses now, never a link-local one.
func TestUI_RAPI35_PairNodeSaysWhatItDoes(t *testing.T) {
	b, err := fs.ReadFile(UI(), "app.js")
	if err != nil {
		t.Fatal(err)
	}
	js := string(b)
	for _, want := range []string{`state = held ? "Held" : "Protected"`, `show("ed-vip", vf,`, `list: "wanaddrs"`, `$("wanaddrs").replaceWith(wanAddrList())`} {
		if !strings.Contains(js, want) {
			t.Errorf("app.js lacks %q", want)
		}
	}
	if strings.Contains(js, `$("ed-vip").replaceChildren(`) {
		t.Error(`the VIP editor uses replaceChildren, which writes a null as "null"`)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed: checked from the source only")
	}
	fn := func(name string) string {
		from := strings.Index(js, "function "+name+"(")
		to := strings.Index(js[from:], "\n}\n")
		if from < 0 || to < 0 {
			t.Fatalf("%s moved: update this test", name)
		}
		return js[from : from+to+3]
	}
	script := `
const h = (tag, attrs, ...kids) => ({ tag, attrs, kids, append(c) { this.kids.push(c); } });
const orig = { wan: { address: "203.0.113.2/29", secondary: ["203.0.113.4/29"] }, "ha.vip": { wan: "203.0.113.3/29", lan: "10.0.0.1/24" } };
let ifacesNow = [{ name: "wan0", role: "WAN", addresses: ["203.0.113.2/29", "fe80::1/64"] }, { name: "wan1", role: "uplink, tier 2", addresses: ["198.51.100.7/24"] },
  { name: "lan0", role: "zone lan0", addresses: ["10.0.0.2/24"] }];
` + fn("haMode") + fn("wanAddrList") + `
console.log(JSON.stringify({
  modes: [haMode({ role: "primary", state: "MASTER" }), haMode({ role: "secondary", state: "BACKUP" }), haMode({ role: "primary", state: "FAULT", hold: { on: true } }), haMode({ role: "primary", state: "" })],
  addrs: wanAddrList().kids.map(o => o.attrs.value) }));
`
	out, err := exec.Command(node, "-e", script).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, out)
	}
	var got struct {
		Modes []string `json:"modes"`
		Addrs []string `json:"addrs"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	if m := strings.Join(got.Modes, " | "); m != "HA pair · primary, active | HA pair · secondary, standby | HA pair · primary, held | HA pair · primary, starting" {
		t.Errorf("modes %q", m)
	}
	if a := strings.Join(got.Addrs, " "); a != "203.0.113.2 203.0.113.4 203.0.113.3 198.51.100.7" {
		t.Errorf("wan_ip choices %q", a)
	}
}
