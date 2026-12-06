// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html/template"
	"net/http"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// The feature boxes on the pages (R-WEB-67): a column of boxes on every page of a session, each a link to /feature/<id>, which shows the box's items and the
// structured editors (R-WEB-36) of the sections the feature owns. Saving there changes the session's draft as the walk does; it never writes a file.

// draftText is the document the boxes judge: the editor's (after the device step and the import), else the device step's draft.
func (s *Server) draftText() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		return s.edit.YAML
	}
	return s.device
}

// findingPath is the key a check's finding is about (R-WEB-51 kinds onto R-WEB-67's keys).
func findingPath(kind string) string {
	switch kind {
	case KindDHCPOverlap:
		return "lan.dhcp"
	case KindAddressInUse:
		return "lan.address"
	}
	return ""
}

// areaPath is the key an import line of a walk area is about, for the box it belongs to.
func areaPath(a WalkArea) string {
	switch a {
	case AreaInterfaces:
		return "lan"
	case AreaDHCP:
		return "lan.dhcp"
	case AreaDNS:
		return "dns"
	case AreaFirewall:
		return "firewall.port_forwards"
	case AreaRoutes:
		return "routes"
	case AreaRouting:
		return "routing"
	}
	return ""
}

// boxInput gathers the session's state for Boxes (R-WEB-68). An empty draft gives nil: the column is not shown until there is something to judge.
func (s *Server) boxInput() *BoxInput {
	text := s.draftText()
	if strings.TrimSpace(text) == "" {
		return nil
	}
	doc, err := config.Parse([]byte(text))
	if err != nil {
		return &BoxInput{Errors: []string{"invalid YAML: " + err.Error()}}
	}
	in := &BoxInput{Doc: doc, Errors: Validate([]byte(text)), Workstation: s.opt.Workstation, HAMode: DocHAMode(doc)}
	if in.HAMode == HAUnset && s.flow.Done(StepDevice) {
		in.HAMode = HAStandalone // the device step chose a style without a pair
	}
	for _, f := range s.findings() {
		if f.Unchecked { // R-WEB-68: a check that could not run says nothing about the feature
			continue
		}
		in.Warnings = append(in.Warnings, Note{Path: findingPath(f.Kind), Text: f.Text()})
	}
	s.mu.Lock()
	report := s.edit.Report
	s.mu.Unlock()
	for _, it := range reportItems(report) {
		if it.Level == "not migrated" {
			continue
		}
		if ans := s.flow.Answer(it.Walk); ans == AnswerAccepted || ans == AnswerChanged {
			continue
		}
		if p := areaPath(it.Walk); p != "" && strings.Contains(strings.ToLower(it.Level), "review") {
			in.Open = append(in.Open, Note{Path: p, Text: it.Area + ": " + it.Text})
		}
	}
	for _, c := range s.flow.Conflicts() {
		if c.Choice == "" && !c.Peer {
			in.Conflicts = append(in.Conflicts, Note{Path: c.Path, Text: c.Kind + " (device " + c.Device + ", import " + c.Import + ")"})
		}
	}
	return in
}

// boxes are the session's boxes for the column; nil without a draft.
func (s *Server) boxes() []Box {
	in := s.boxInput()
	if in == nil {
		return nil
	}
	return Boxes(*in)
}

func featureByID(id string) (Feature, bool) {
	for _, f := range Features {
		if f.ID == id {
			return f, true
		}
	}
	return Feature{}, false
}

// topKeys are the top-level sections a feature's keys live in (lan.dhcp -> lan): the editors are per section (R-WEB-36).
func featureSections(f Feature) func(string) bool {
	set := map[string]bool{}
	for _, k := range f.Keys {
		top, _, _ := strings.Cut(k, ".")
		set[top] = true
	}
	return func(k string) bool { return set[k] }
}

type featurePage struct {
	Box      Box
	Sections template.HTML
	Empty    bool
	Notes    []string
	Saved    bool
}

func (s *Server) featurePage(f Feature) featurePage {
	p := featurePage{Box: Box{Feature: f, Name: f.Title, Colour: Grey}}
	for _, b := range s.boxes() {
		if b.ID == f.ID {
			p.Box = b
		}
	}
	text := s.draftText()
	if strings.TrimSpace(text) == "" {
		p.Empty = true
		return p
	}
	if len(f.Keys) > 0 {
		p.Sections = sectionsHTMLOnly(text, fileMine, Validate([]byte(text)), featureSections(f))
	}
	return p
}

// getFeature is GET /feature/{id}: any feature, at any time (R-WEB-67).
func (s *Server) getFeature(w http.ResponseWriter, r *http.Request) {
	f, ok := featureByID(r.PathValue("id"))
	if !ok {
		s.refuse(w, http.StatusNotFound, "There is no such feature.", "Nothing was changed. Choose a box on the right.", "/", "Back to the start")
		return
	}
	p := s.featurePage(f)
	p.Saved = r.URL.Query().Get("saved") == "1"
	s.render(w, "feature", p)
}

// postFeature applies the feature's section editors to the session's draft (as the walk's "use my changes" does) and shows the box again.
func (s *Server) postFeature(w http.ResponseWriter, r *http.Request) {
	f, ok := featureByID(r.PathValue("id"))
	if !ok {
		s.refuse(w, http.StatusNotFound, "There is no such feature.", "Nothing was changed.", "/", "Back to the start")
		return
	}
	if !s.readForm(w, r, "/feature/"+f.ID, "Back to "+f.Title) {
		return
	}
	text := s.draftText()
	if strings.TrimSpace(text) == "" {
		http.Redirect(w, r, "/feature/"+f.ID, http.StatusSeeOther)
		return
	}
	next, notes := applySections(text, r.PostForm, fileMine)
	if len(notes) > 0 {
		p := s.featurePage(f)
		p.Notes = notes
		s.render(w, "feature", p)
		return
	}
	s.mu.Lock()
	if strings.TrimSpace(s.edit.YAML) != "" {
		s.edit.YAML = next
	} else {
		s.device = next
	}
	s.mu.Unlock()
	s.opt.Activity.Event("feature-save", "feature", f.ID)
	http.Redirect(w, r, "/feature/"+f.ID+"?saved=1", http.StatusSeeOther)
}

const featureTmpl = `
{{define "boxcol"}}{{if .}}<aside class="fbox-col" aria-label="Features">
{{range .}}<a class="fbox fbox--{{.Colour}}" href="/feature/{{.ID}}" title="{{.Reason}}"><span class="fbox__name">{{.Name}}</span><span class="fbox__why">{{.Reason}}</span></a>
{{end}}</aside>{{end}}{{end}}

{{define "feature"}}{{template "headw"}}
{{template "boxcol" boxes}}
<section class="fpage">
<h2>{{.Box.Name}} <span class="fbox-dot fbox--{{.Box.Colour}}">{{.Box.Colour}}</span></h2>
<p class="mut">{{.Box.Reason}}</p>
{{if .Saved}}<p class="ok">Saved to the draft. Nothing is applied: the review is the way out.</p>{{end}}
{{range .Notes}}<p class="bad">{{.}}</p>{{end}}
{{if .Box.Items}}<ul class="fitems">{{range .Box.Items}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Empty}}<p>There is no draft yet. <a href="/">Start with the device</a>, or <a href="/import">import an OPNsense or pfSense config</a>.</p>
{{else if .Sections}}<form method="post" action="/feature/{{.Box.ID}}">
<div class="secs">{{.Sections}}</div>
<p><button type="submit" class="p">Save to the draft</button></p>
</form>
{{else}}<p class="mut">This feature has no settings to edit yet.</p>{{end}}
<p><a href="/review">The review</a> · <a href="/flow">The steps</a></p>
</section>
{{template "footw"}}{{end}}
`

const featureCSS = `
.fbox-col{position:fixed;right:12px;top:72px;width:190px;display:flex;flex-direction:column;gap:6px;z-index:5;max-height:calc(100vh - 90px);overflow:auto}
.fbox{display:block;border-radius:6px;padding:6px 9px;text-decoration:none;border:1px solid transparent;color:inherit;background:var(--surface-2,#eee)}
.fbox__name{display:block;font-weight:600}
.fbox__why{display:block;font-size:.8em;opacity:.8}
.fbox--grey{border-color:#9aa0a6;color:#5f6368}
.fbox--green{border-color:#1e8e3e;background:#e6f4ea}
.fbox--yellow{border-color:#f9ab00;background:#fef7e0}
.fbox--red{border-color:#d93025;background:#fce8e6}
.fbox-dot{font-size:.6em;padding:2px 6px;border-radius:4px;vertical-align:middle;border:1px solid}
body:has(.fbox-col) main{margin-right:220px}
`
