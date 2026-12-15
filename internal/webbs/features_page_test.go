// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// TestFeatures_RWEB67_ColumnOnEveryPageAndAnyFeatureAnyTime: once there is a draft, the session's pages carry the box column with a link per box; any
// feature page opens at any time, even with the steps' gate closed; before a draft the column is absent and a feature page says where to start.
func TestFeatures_RWEB67_ColumnOnEveryPageAndAnyFeatureAnyTime(t *testing.T) {
	f := newEnforced(t)
	if body := f.do(http.MethodGet, "/", nil, nil).Body.String(); strings.Contains(body, `class="fbox-col"`) {
		t.Error("no draft yet: no column")
	}
	if rec := f.do(http.MethodGet, "/feature/dhcp", nil, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "There is no draft yet") {
		t.Fatalf("feature before a draft: %d", rec.Code)
	}
	f.deviceDone()
	body := f.do(http.MethodGet, "/", nil, nil).Body.String()
	for _, fe := range Features {
		if !strings.Contains(body, `href="/feature/`+fe.ID+`"`) {
			t.Errorf("the column lacks %s", fe.ID)
		}
	}
	if !strings.Contains(body, "fbox--green") || !strings.Contains(body, ">Standalone<") {
		t.Error("a valid standalone draft: green boxes and the HA box named Standalone")
	}
	// nothing is gated: the walk opens without an import, and so does any feature page
	if rec := f.do(http.MethodGet, "/walk", nil, nil); rec.Code != http.StatusOK {
		t.Fatalf("walk before the import: %d", rec.Code)
	}
	for _, id := range []string{"zones", "dhcp", "acme"} {
		if rec := f.do(http.MethodGet, "/feature/"+id, nil, nil); rec.Code != http.StatusOK {
			t.Errorf("feature %s: %d", id, rec.Code)
		}
	}
	if rec := f.do(http.MethodGet, "/feature/nope", nil, nil); rec.Code != http.StatusNotFound {
		t.Errorf("an unknown feature: %d", rec.Code)
	}
}

// TestFeatures_RWEB67_SaveChangesTheDraftAndTheColour: a change on a feature page goes to the session's draft (no file), and the box follows: an invalid
// DHCP range turns DHCP red and leaves Zones green.
func TestFeatures_RWEB67_SaveChangesTheDraftAndTheColour(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	before := f.s.draftText()
	page := f.do(http.MethodGet, "/feature/dhcp", nil, nil).Body.String()
	if !strings.Contains(page, `name="f.m.lan`) {
		t.Fatalf("the DHCP page has no lan editor:\n%s", text(page))
	}
	// the section as text wins over the fields (R-WEB-36): the lan section with a range that holds the LAN address
	m := regexp.MustCompile(`name="rawo\.m\.lan" value="([^"]*)"`).FindStringSubmatch(page)
	if m == nil {
		t.Fatalf("no lan section text on the page:\n%s", text(page))
	}
	lan := html.UnescapeString(m[1])
	bad := regexp.MustCompile(`(?m)^(\s*)range:.*$`).ReplaceAllString(lan, "${1}range: [10.10.0.1, 10.10.0.50]")
	if bad == lan {
		t.Fatalf("no range in the lan section:\n%s", lan)
	}
	rec := f.do(http.MethodPost, "/feature/dhcp", url.Values{"raw.m.lan": {bad}, "rawo.m.lan": {lan}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("save: %d %s", rec.Code, text(rec.Body.String()))
	}
	if f.s.draftText() == before {
		t.Fatal("the draft did not change")
	}
	cs := colours(f.s.boxes())
	if cs["dhcp"] != Red || cs["zones"] != Green {
		t.Errorf("after a bad range: dhcp %s zones %s", cs["dhcp"], cs["zones"])
	}
}

// TestFeatures_RWEB67_APageShowsOnlyItsKeys: the DHCP page shows lan's dhcp fields and the zone's name, not its address or match; the Zones page shows the
// address and not dhcp.
func TestFeatures_RWEB67_APageShowsOnlyItsKeys(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	dhcp := f.do(http.MethodGet, "/feature/dhcp", nil, nil).Body.String()
	zones := f.do(http.MethodGet, "/feature/zones", nil, nil).Body.String()
	for _, c := range []struct {
		page, field string
		want        bool
	}{
		{dhcp, `name="f.m.lan/dhcp/range"`, true}, {dhcp, `name="f.m.lan/name"`, true},
		{dhcp, `name="f.m.lan/address"`, false}, {dhcp, `name="f.m.lan/match/mac"`, false},
		{zones, `name="f.m.lan/address"`, true}, {zones, `name="f.m.lan/dhcp/range"`, false},
	} {
		if strings.Contains(c.page, c.field) != c.want {
			t.Errorf("%s shown = %v, want %v", c.field, !c.want, c.want)
		}
	}
}

// TestFeatures_RWEB69_ModePickerOpensTheFormOnThatStyle: the HA page offers the four modes, Split-HA refused as not built; a mode opens the device form on its
// style.
func TestFeatures_RWEB69_ModePickerOpensTheFormOnThatStyle(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	page := f.do(http.MethodGet, "/feature/ha", nil, nil).Body.String()
	for _, want := range []string{`href="/?topology=standalone"`, `href="/?topology=shared-ha"`, `href="/?topology=vip-ha"`, "Split-HA <small>not built"} {
		if !strings.Contains(page, want) {
			t.Errorf("the HA page lacks %s", want)
		}
	}
	if !strings.Contains(page, `fmode fmode--on" href="/?topology=standalone"`) {
		t.Error("the current mode (Standalone) is not marked")
	}
	form := f.do(http.MethodGet, "/?topology=shared-ha", nil, nil).Body.String()
	if !regexp.MustCompile(`value="shared-ha"[^>]*checked`).MatchString(form) {
		t.Error("the form did not open on the shared-WAN style")
	}
}

// TestFeatures_RWEB72_TurnOnAddsAStartingSection: Time, IPv6 tunnels and DynDNS are grey with "Turn on"; turning one on adds its section to the draft and
// its editor appears. Time is green at once; the tunnel and DynDNS are red, the validator naming what to fill in; a second "Turn on" is refused.
func TestFeatures_RWEB72_TurnOnAddsAStartingSection(t *testing.T) {
	for _, tc := range []struct {
		id, colour, field string
	}{
		{"time", Green, `name="f.m.time/servers/0/host"`},
		{"tunnels6", Red, `name="f.m.wan/ipv6/tunnel/server_ipv4"`},
		{"ddns", Red, `name="f.m.ddns/0/name"`},
	} {
		t.Run(tc.id, func(t *testing.T) {
			f := newEnforced(t)
			f.deviceDone()
			if page := f.do(http.MethodGet, "/feature/"+tc.id, nil, nil).Body.String(); !strings.Contains(page, `action="/feature/`+tc.id+`/on"`) {
				t.Fatalf("no Turn on:\n%s", text(page))
			}
			if rec := f.do(http.MethodPost, "/feature/"+tc.id+"/on", url.Values{}, nil); rec.Code != http.StatusSeeOther {
				t.Fatalf("turn on: %d %s", rec.Code, text(rec.Body.String()))
			}
			if got := colours(f.s.boxes())[tc.id]; got != tc.colour {
				t.Errorf("after Turn on: %s, want %s", got, tc.colour)
			}
			page := f.do(http.MethodGet, "/feature/"+tc.id, nil, nil).Body.String()
			if !strings.Contains(page, tc.field) {
				t.Errorf("the editor lacks %s:\n%s", tc.field, text(page))
			}
			if rec := f.do(http.MethodPost, "/feature/"+tc.id+"/on", url.Values{}, nil); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "already set") {
				t.Errorf("a second Turn on: %d", rec.Code)
			}
		})
	}
}

// TestFeatures_RWEB67_ReviewRefusesWhileABoxIsRed: the review's ending names a red box and saves nothing; DynDNS turned on and left empty is red.
func TestFeatures_RWEB67_ReviewRefusesWhileABoxIsRed(t *testing.T) {
	f := newFlow(t, 5)
	f.login("testcode")
	f.deviceDone()
	f.s.edit.YAML = f.s.device
	if rec := f.do(http.MethodPost, "/feature/ddns/on", url.Values{}, nil); rec.Code != http.StatusSeeOther {
		t.Fatalf("turn on: %d", rec.Code)
	}
	rec := f.do(http.MethodPost, "/review/save", url.Values{"ending": {"draft"}}, nil)
	if !strings.Contains(rec.Body.String(), "the DynDNS box is red") {
		t.Fatalf("the ending was not refused for the red box: %d\n%s", rec.Code, text(rec.Body.String()))
	}
	if f.s.savedOK {
		t.Error("a draft was written")
	}
}

// TestFeatures_RWEB70_BindZonesToNICsOnTheDevice: on the device the Zones page lists every zone with this machine's NICs; an unbound LAN is yellow and
// binding it turns Zones green; a MAC that is not on the machine is refused; the workstation has no binding.
func TestFeatures_RWEB70_BindZonesToNICsOnTheDevice(t *testing.T) {
	sys := t.TempDir()
	fakeNIC(t, sys, "enp1s0", "52:54:00:00:00:01", "1", "up", true)
	fakeNIC(t, sys, "enp2s0", "52:54:00:00:00:02", "0", "down", true)
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", SysRoot: sys})
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes()}
	f.login("testcode")
	doc, err := parseTree(deviceYAML(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	zoneEntries(doc.Content[0], func(_ string, n *yaml.Node) {
		if i, _ := mapGet(n, "match"); i >= 0 {
			n.Content = append(n.Content[:i], n.Content[i+2:]...)
		}
	})
	if s.edit.YAML, err = yamlText(doc); err != nil {
		t.Fatal(err)
	}
	if got := zoneBindings(s.edit.YAML); len(got) != 2 || got[1].MAC != "" {
		t.Fatalf("bindings %+v", got)
	}
	if c := colours(s.boxes())["zones"]; c != Yellow {
		t.Fatalf("an unbound zone: %s", c)
	}
	s.opt.Workstation = true
	if c := colours(s.boxes())["zones"]; c != Green {
		t.Fatalf("an unbound zone on the workstation: %s", c)
	}
	s.opt.Workstation = false
	page := f.do(http.MethodGet, "/feature/zones", nil, nil).Body.String()
	if !strings.Contains(page, `name="nic.lan"`) || !strings.Contains(page, "enp2s0 · 52:54:00:00:00:02 · no link") {
		t.Fatalf("no binding table:\n%s", text(page))
	}
	if rec := f.do(http.MethodPost, "/feature/zones/nics", url.Values{"nic.lan": {"aa:aa:aa:aa:aa:aa"}}, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("a NIC not on the machine: %d", rec.Code)
	}
	rec := f.do(http.MethodPost, "/feature/zones/nics", url.Values{"nic.wan": {"52:54:00:00:00:01"}, "nic.lan": {"52:54:00:00:00:02"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("bind: %d %s", rec.Code, text(rec.Body.String()))
	}
	if got := zoneBindings(s.edit.YAML); got[0].MAC != "52:54:00:00:00:01" || got[1].MAC != "52:54:00:00:00:02" {
		t.Errorf("after binding: %+v", got)
	}
	if c := colours(s.boxes())["zones"]; c != Green {
		t.Errorf("all bound: %s (%v)", c, Validate([]byte(s.edit.YAML)))
	}
	s.opt.Workstation = true
	if rec := f.do(http.MethodPost, "/feature/zones/nics", url.Values{"nic.lan": {"52:54:00:00:00:02"}}, nil); rec.Code != http.StatusConflict {
		t.Errorf("the workstation binds nothing: %d", rec.Code)
	}
}

// TestFeatures_RWEB67_TheColumnMarksTheImport: after an import the column marks the boxes it filled; before it, none.
func TestFeatures_RWEB67_TheColumnMarksTheImport(t *testing.T) {
	f := newEnforced(t)
	f.deviceDone()
	if strings.Contains(f.do(http.MethodGet, "/", nil, nil).Body.String(), `class="fbox__imp"`) {
		t.Fatal("a box is marked before any import")
	}
	f.toWalk(t)
	body := f.do(http.MethodGet, "/", nil, nil).Body.String()
	if !regexp.MustCompile(`href="/feature/dns"[^>]*><span class="fbox__name">DNS <small class="fbox__imp"`).MatchString(body) {
		t.Errorf("the DNS box is not marked after an import that sets dns")
	}
	if strings.Contains(text(f.do(http.MethodGet, "/feature/acme", nil, nil).Body.String()), "filled from the import") {
		t.Error("Let's Encrypt is marked, the import has no acme")
	}
}

// TestFeatures_RWEB70_QWEB13_DeviceNamesOnTheWorkstation: on the workstation the Zones box offers a device name for the WAN and each zone, suggested
// ens18 onward (the connected node's NIC names when one was read, and the HA interface too); Set writes `match: {name: ...}` into the draft, which
// validates; a name that is no interface name and one device for two zones are refused; the device refuses the route.
func TestFeatures_RWEB70_QWEB13_DeviceNamesOnTheWorkstation(t *testing.T) {
	s, err := New(Options{Listen: "127.0.0.1:8444", OutDir: t.TempDir(), StateDir: t.TempDir(), Code: "testcode", SysRoot: t.TempDir(), Workstation: true})
	if err != nil {
		t.Fatal(err)
	}
	f := &flow{t: t, s: s, h: s.routes()}
	f.login("testcode")
	doc, err := parseTree(deviceYAML(t, nil))
	if err != nil {
		t.Fatal(err)
	}
	zoneEntries(doc.Content[0], func(_ string, n *yaml.Node) {
		if i, _ := mapGet(n, "match"); i >= 0 {
			n.Content = append(n.Content[:i], n.Content[i+2:]...)
		}
	})
	if s.edit.YAML, err = yamlText(doc); err != nil {
		t.Fatal(err)
	}
	page := f.do(http.MethodGet, "/feature/zones", nil, nil).Body.String()
	for _, want := range []string{`name="dev.wan" value="ens18"`, `name="dev.lan" value="ens19"`, "suggested, not set yet", "Device on the node"} {
		if !strings.Contains(page, want) {
			t.Fatalf("the device table lacks %q:\n%s", want, text(page))
		}
	}
	if strings.Contains(page, `name="nic.`) {
		t.Error("the workstation shows the device's NIC table")
	}
	for name, form := range map[string]url.Values{
		"not a device name": {"dev.wan": {"a/b"}},
		"one device twice":  {"dev.wan": {"ens18"}, "dev.lan": {"ens18"}},
	} {
		if rec := f.do(http.MethodPost, "/feature/zones/devices", form, nil); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d", name, rec.Code)
		}
	}
	rec := f.do(http.MethodPost, "/feature/zones/devices", url.Values{"dev.wan": {"ens18"}, "dev.lan": {"ens19"}}, nil)
	if rec.Code != http.StatusSeeOther {
		t.Fatalf("set: %d %s", rec.Code, text(rec.Body.String()))
	}
	got, _ := deviceBindings(s.edit.YAML, nil)
	if len(got) != 2 || got[0].Device != "ens18" || got[1].Device != "ens19" {
		t.Errorf("after set: %+v", got)
	}
	for _, e := range Validate([]byte(s.edit.YAML)) {
		if strings.Contains(e, "match") {
			t.Errorf("the validator refuses a device name: %s", e)
		}
	}
	if !strings.Contains(f.do(http.MethodGet, "/feature/zones", nil, nil).Body.String(), `name="dev.lan" value="ens19"`) {
		t.Error("the set name is not shown again")
	}
	// a connected node's names come first, and the HA interface is a slot
	ha := "wan: {name: wan0}\nlan: {name: lan0}\nha: {interface: {name: ha0}}\n"
	b, names := deviceBindings(ha, []string{"enp1s0", "enp2s0", "enp3s0"})
	if len(b) != 3 || b[0].Suggest != "enp1s0" || b[1].Suggest != "enp2s0" || b[2].Key != "ha" || b[2].Suggest != "enp3s0" || names[0] != "enp1s0" {
		t.Errorf("probed suggestions: %+v %v", b, names)
	}
	s.opt.Workstation = false
	if rec := f.do(http.MethodPost, "/feature/zones/devices", url.Values{"dev.wan": {"ens18"}}, nil); rec.Code != http.StatusConflict {
		t.Errorf("the device takes no device name: %d", rec.Code)
	}
}
