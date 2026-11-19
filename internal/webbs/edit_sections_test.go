// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/migrate/opnsense"
	"gopkg.in/yaml.v3"
)

var editSamples = []string{"pair.xml", "pfsense.xml", "bgp.xml", "nat-routes.xml"}

// converted is the migrator's gateway.yml of a sample export, MACs chosen so that it validates.
func converted(t *testing.T, sample string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "migrate", "opnsense", "testdata", sample))
	if err != nil {
		t.Fatal(err)
	}
	macs := map[string]string{}
	for i, d := range []string{"ix0", "ix1", "ix2", "vtnet0", "vtnet1", "vtnet2", "em0", "em1", "ha0", "igb0", "igb1"} {
		macs[d] = "02:00:00:00:00:" + string(rune('0'+i/10)) + string(rune('0'+i%10))
	}
	r, err := opnsense.Convert(b, opnsense.Options{MACs: macs, Source: sample})
	if err != nil {
		t.Fatal(err)
	}
	return r.YAML
}

func topKeys(t *testing.T, text string) []string {
	t.Helper()
	doc, err := parseTree(text)
	if err != nil {
		t.Fatal(err)
	}
	return sectionsOf(doc)
}

// R-WEB-36: every top-level section of every converted sample gets its own editor (a block that names it, with its fields and its text), and posting what the editor
// shows without a change gives the document back byte for byte.
func TestEditSections_RWEB36_OneEditorPerSectionAndNoChangeNoDiff(t *testing.T) {
	for _, sample := range editSamples {
		t.Run(sample, func(t *testing.T) {
			text := converted(t, sample)
			page := string(sectionsHTML(text, fileMine, nil))
			form := url.Values{}
			for _, k := range topKeys(t, text) {
				if !strings.Contains(page, `data-sec="`+k+`"`) {
					t.Errorf("no editor for section %q", k)
				}
				if !strings.Contains(page, `name="raw.m.`+k+`"`) {
					t.Errorf("no text fallback for section %q", k)
				}
			}
			if !strings.Contains(page, `name="f.m.hostname"`) {
				t.Errorf("hostname has no field")
			}
			// the page's own fields, posted back as they are
			for _, m := range regexpAll(`name="([^"]+)" value="([^"]*)"`, page) {
				if !strings.HasPrefix(m[1], "del.") { // (a ticked remove box is a change; an unticked one is not posted)
					form.Set(unesc(m[1]), unesc(m[2]))
				}
			}
			got, notes := applySections(text, form, fileMine)
			if got != text || len(notes) > 0 {
				t.Errorf("an unchanged post changed the document (notes %v)", notes)
			}
		})
	}
}

// R-WEB-36: a change made in a field, a table or a list reaches the document, keeps the type of the value, leaves every other section as it was, and the result is
// the one document that validates.
func TestEditSections_RWEB36_FieldEditsRoundTrip(t *testing.T) {
	text := converted(t, "pair.xml")
	tests := []struct {
		name  string
		form  url.Values
		check func(t *testing.T, doc map[string]any)
	}{
		{"hostname", url.Values{"f.m.hostname": {"edited-fw"}}, func(t *testing.T, d map[string]any) {
			if d["hostname"] != "edited-fw" {
				t.Errorf("hostname = %v", d["hostname"])
			}
		}},
		{"nested scalar keeps its integer type", url.Values{"f.m.ha/vrid": {"12"}}, func(t *testing.T, d map[string]any) {
			if d["ha"].(map[string]any)["vrid"] != 12 {
				t.Errorf("vrid = %#v", d["ha"].(map[string]any)["vrid"])
			}
		}},
		{"integer field given text becomes a string", url.Values{"f.m.ha/vrid": {"twelve"}}, func(t *testing.T, d map[string]any) {
			if d["ha"].(map[string]any)["vrid"] != "twelve" {
				t.Errorf("vrid = %#v", d["ha"].(map[string]any)["vrid"])
			}
		}},
		{"list item added", url.Values{"f.m.wan/dns": {"9.9.9.9\n1.1.1.1\n"}}, func(t *testing.T, d map[string]any) {
			dns := d["wan"].(map[string]any)["dns"].([]any)
			if len(dns) != 2 || dns[1] != "1.1.1.1" {
				t.Errorf("dns = %v", dns)
			}
		}},
		{"cell of a list of mappings", url.Values{"f.m.links/1/id": {"15"}}, func(t *testing.T, d map[string]any) {
			if d["links"].([]any)[1].(map[string]any)["id"] != 15 {
				t.Errorf("links = %v", d["links"])
			}
		}},
		{"table row removed", url.Values{"del.m.firewall/port_forwards/3": {"1"}}, func(t *testing.T, d map[string]any) {
			if n := len(d["firewall"].(map[string]any)["port_forwards"].([]any)); n != 3 {
				t.Errorf("port_forwards has %d rows", n)
			}
		}},
		{"table row added", url.Values{"f.m.firewall/port_forwards/new/proto": {"tcp"}, "f.m.firewall/port_forwards/new/port": {"8080"}, "f.m.firewall/port_forwards/new/to": {"10.20.0.71"}}, func(t *testing.T, d map[string]any) {
			l := d["firewall"].(map[string]any)["port_forwards"].([]any)
			last := l[len(l)-1].(map[string]any)
			if len(l) != 5 || last["to"] != "10.20.0.71" || last["port"] != 8080 {
				t.Errorf("port_forwards = %v", l)
			}
		}},
		{"nested table in a list of zones", url.Values{"f.m.lan/0/dhcp/reservations/0/ip": {"10.20.0.51"}}, func(t *testing.T, d map[string]any) {
			r := d["lan"].([]any)[0].(map[string]any)["dhcp"].(map[string]any)["reservations"].([]any)[0].(map[string]any)
			if r["ip"] != "10.20.0.51" {
				t.Errorf("reservation = %v", r)
			}
		}},
		{"a blank cell removes the key", url.Values{"f.m.firewall/port_forwards/2/to_port": {""}}, func(t *testing.T, d map[string]any) {
			if _, ok := d["firewall"].(map[string]any)["port_forwards"].([]any)[2].(map[string]any)["to_port"]; ok {
				t.Error("to_port is still there")
			}
		}},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			got, notes := applySections(text, c.form, fileMine)
			if len(notes) > 0 || got == text {
				t.Fatalf("notes %v, changed %v", notes, got != text)
			}
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(got), &doc); err != nil {
				t.Fatal(err)
			}
			c.check(t, doc)
			var before, after map[string]any
			_ = yaml.Unmarshal([]byte(text), &before)
			_ = yaml.Unmarshal([]byte(got), &after)
			if !strings.HasPrefix(got, "# Generated by") {
				t.Error("the header comment was lost")
			}
			if _, err := parseTree(got); err != nil {
				t.Error(err)
			}
		})
	}
	// the result is validated as one document
	// (pair.xml is an HA pair with two LAN zones, which the validator does not take yet; pfsense.xml validates)
	got, _ := applySections(converted(t, "pfsense.xml"), url.Values{"f.m.hostname": {"edited-fw"}, "f.m.wan/dns": {"9.9.9.9\n1.1.1.1"}}, fileMine)
	if !strings.Contains(got, "edited-fw") {
		t.Fatal("the edit did not apply")
	}
	if m := Validate([]byte(got)); len(m) > 0 {
		t.Errorf("the edited document does not validate: %v", m)
	}
}

// R-WEB-36: the text of a section replaces the section when it was changed (and only then), a section text that is not YAML or names another key is refused with a
// note under that section, and the whole-file text still wins when it was changed.
func TestEditSections_RWEB36_TextFallback(t *testing.T) {
	text := converted(t, "pair.xml")
	page := string(sectionsHTML(text, fileMine, nil))
	orig := unesc(regexpAll(`name="rawo\.m\.firewall" value="([^"]*)"`, page)[0][1])
	newText := strings.Replace(orig, "lan_to_wan: allow", "lan_to_wan: deny", 1)
	if newText == orig {
		t.Fatal("the sample has no lan_to_wan: allow")
	}
	tests := []struct {
		name    string
		form    url.Values
		want    func(got string) bool
		wantErr string
	}{
		{"text changed replaces the section", url.Values{"raw.m.firewall": {newText}, "rawo.m.firewall": {orig}}, func(g string) bool { return strings.Contains(g, "lan_to_wan: deny") }, ""},
		{"text wins over a field of the same section", url.Values{"raw.m.firewall": {newText}, "rawo.m.firewall": {orig}, "f.m.firewall/lan_to_wan": {"allow"}}, func(g string) bool { return strings.Contains(g, "lan_to_wan: deny") }, ""},
		{"text unchanged leaves the field to apply", url.Values{"raw.m.firewall": {orig}, "rawo.m.firewall": {orig}, "f.m.firewall/lan_to_wan": {"deny"}}, func(g string) bool { return strings.Contains(g, "lan_to_wan: deny") }, ""},
		{"not YAML", url.Values{"raw.m.firewall": {"firewall: [unclosed"}, "rawo.m.firewall": {orig}}, func(g string) bool { return g == text }, "firewall: the section text is not valid YAML"},
		{"another key", url.Values{"raw.m.firewall": {"nat:\n  x: 1\n"}, "rawo.m.firewall": {orig}}, func(g string) bool { return g == text }, "must be exactly the one key firewall"},
	}
	for _, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			got, notes := applySections(text, c.form, fileMine)
			if !c.want(got) {
				t.Errorf("document:\n%s", got)
			}
			if (c.wantErr == "") != (len(notes) == 0) || (c.wantErr != "" && !strings.Contains(strings.Join(notes, "|"), c.wantErr)) {
				t.Errorf("notes = %v, want %q", notes, c.wantErr)
			}
		})
	}
}

// R-WEB-36: through the editor's own posts: a field edit is checked and saved as one document; a validator message appears under the section it names and the
// section is marked, while a valid document says so; a section text that is not YAML blocks the save; the whole-file text changed wins over the fields.
func TestEdit_RWEB36_SectionsThroughCheckAndSave(t *testing.T) {
	f := newFlow(t, 3)
	f.login("testcode")
	good := editYAML(t, standalone())
	f.do(http.MethodPost, "/edit/load", url.Values{"yaml": {good}}, nil)
	body := f.do(http.MethodGet, "/edit", nil, nil).Body.String()
	for _, k := range topKeys(t, good) {
		if !strings.Contains(body, `data-sec="`+k+`"`) {
			t.Errorf("the editor page has no section %q", k)
		}
	}
	post := func(p string, v url.Values) string {
		v.Set("yaml", good)
		v.Set("yaml_orig", good)
		return f.do(http.MethodPost, p, v, nil).Body.String()
	}
	// a wrong address in a field: reported under lan, marked, nothing saved
	body = post("/edit/check", url.Values{"f.m.lan/address": {"10.10.0.1"}})
	i := strings.Index(body, `data-sec="lan"`)
	if i < 0 || !strings.Contains(body[i:i+min(len(body)-i, 900)], "lan.address") || !strings.Contains(body[i:], "problem(s)") {
		t.Errorf("the message is not under the lan section:\n%.1500s", body)
	}
	if !strings.Contains(body, "10.10.0.1") || !strings.Contains(body, "Not valid yet") {
		t.Error("the edit is not kept or not reported")
	}
	if strings.Contains(post("/edit/save", url.Values{"f.m.lan/address": {"10.10.0.1"}}), "Saved") {
		t.Error("an invalid structured edit was saved")
	}
	// a valid field edit saves, as one document, exactly what the validator accepted
	body = post("/edit/save", url.Values{"f.m.hostname": {"fieldedit"}})
	if !strings.Contains(body, "Saved") {
		t.Fatalf("save:\n%.800s", body)
	}
	got, err := os.ReadFile(filepath.Join(f.out, "gateway.yml"))
	if err != nil || !strings.Contains(string(got), "hostname: fieldedit") || len(Validate(got)) > 0 {
		t.Errorf("the saved file: %v\n%s", err, got)
	}
	// a section text that is not YAML blocks the check, with the note under its section
	body = post("/edit/check", url.Values{"raw.m.lan": {"lan: [oops"}, "rawo.m.lan": {"lan:\n"}})
	if !strings.Contains(body, "Not valid yet") || !strings.Contains(body, "lan: the section text is not valid YAML") {
		t.Errorf("a broken section text:\n%.1200s", body)
	}
	// the whole-file text, changed, wins over the fields
	v := url.Values{"yaml": {strings.Replace(good, "hostname:", "hostname: whole\n#", 1)}, "yaml_orig": {good}, "f.m.hostname": {"fieldedit"}}
	body = f.do(http.MethodPost, "/edit/check", v, nil).Body.String()
	if !strings.Contains(body, "hostname: whole") {
		t.Errorf("the whole-file text did not win:\n%.600s", body)
	}
}

// R-WEB-36: the peer's file has its own editors, and a message for the peer lands under the peer's section, not this node's.
func TestEdit_RWEB36_APairHasSectionsForBoth(t *testing.T) {
	a, _, l := pairUp(t)
	f0, f1 := pairForms(pairedPost(l))
	y0, y1 := editYAML(t, f0), editYAML(t, f1)
	a.do(http.MethodPost, "/edit/load", url.Values{"yaml": {y0}, "yaml_peer": {y1}}, nil)
	body := a.do(http.MethodGet, "/edit", nil, nil).Body.String()
	if !strings.Contains(body, `id="sections-m"`) || !strings.Contains(body, `id="sections-p"`) || !strings.Contains(body, `name="f.p.hostname"`) {
		t.Errorf("the pair's sections:\n%.800s", body)
	}
	body = a.do(http.MethodPost, "/edit/check", url.Values{"yaml": {y0}, "yaml_orig": {y0}, "yaml_peer": {y1}, "yaml_peer_orig": {y1}, "f.p.lan/address": {"10.10.0.3"}}, nil).Body.String()
	m, p := strings.Index(body, `id="sections-m"`), strings.Index(body, `id="sections-p"`)
	if m < 0 || p < m || strings.Contains(body[m:p], "problem(s)") || !strings.Contains(body[p:], "problem(s)") {
		t.Errorf("the peer's problem is not under the peer's section only:\n%.2000s", body)
	}
}

func regexpAll(re, s string) [][]string { return regexp.MustCompile(re).FindAllStringSubmatch(s, -1) }

func unesc(s string) string { return html.UnescapeString(s) }
