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
	if s.importRaw != "" { // R-WEB-67: the boxes the import filled are marked
		if d, err := config.Parse([]byte(s.importRaw)); err == nil {
			in.Imported = d
		}
	}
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

// featureKeeps says which keys below a section a feature's page shows: the keys it owns (the longest owner, so Zones does not show lan.dhcp), the
// way down to them, and a zone's name, so each zone is recognisable.
func featureKeeps(f Feature) func(string) bool {
	return func(path string) bool {
		var segs []string
		for _, s := range strings.Split(path, "/") {
			if s != "" && strings.Trim(s, "0123456789") != "" {
				segs = append(segs, s)
			}
		}
		p := strings.Join(segs, ".")
		if p == "lan.name" {
			return true
		}
		for _, k := range f.Keys {
			if strings.HasPrefix(k, p+".") { // on the way down to an owned key
				return true
			}
		}
		for _, id := range owners(p) {
			if id == f.ID {
				return true
			}
		}
		return false
	}
}

// modeView is one HA mode on the HA box's page (R-WEB-69).
type modeView struct {
	Name, Href, Why string
	Current         bool
}

// haModes are the four modes: each opens the device form on its style; Split-HA is offered and refused as not built.
func haModes(current string) []modeView {
	href := map[string]string{HAStandalone: "/?topology=" + Standalone, HAShared: "/?topology=" + SharedHA, HAVIP: "/?topology=" + VIPHA}
	var out []modeView
	for _, m := range HAModes {
		v := modeView{Name: m, Href: href[m], Current: m == current}
		if m == HASplit {
			v.Why = "not built yet: two nodes that each carry their own slice (docs/dev/SPLIT-HA.md)"
		}
		out = append(out, v)
	}
	return out
}

type featurePage struct {
	Zones     []zoneBind // R-WEB-70: the Zones box on the device
	NICs      []NIC
	Devices   []devBind // R-WEB-70, Q-WEB-13: the Zones box on the workstation
	DevNames  []string
	CanTurnOn bool       // R-WEB-72: the box is grey and the feature has a starting section
	TurnOnWhy string     // what the starting section holds
	Modes     []modeView // the HA box only
	Box       Box
	Sections  template.HTML
	Empty     bool
	Notes     []string
	Saved     bool
}

func (s *Server) featurePage(f Feature) featurePage {
	p := featurePage{Box: Box{Feature: f, Name: f.Title, Colour: Grey}}
	if f.ID == "ha" {
		mode := HAUnset
		if in := s.boxInput(); in != nil {
			mode = in.HAMode
		}
		p.Modes = haModes(mode)
	}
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
	if f.ID == "zones" && !s.opt.Workstation {
		p.Zones, p.NICs = zoneBindings(text), s.nicsNow()
	}
	if f.ID == "zones" && s.opt.Workstation {
		var probed []string
		if n, ok := s.probedNICs(); ok {
			for _, x := range n {
				probed = append(probed, x.Name)
			}
		}
		p.Devices, p.DevNames = deviceBindings(text, probed)
	}
	if st, ok := starters[f.ID]; ok && p.Box.Colour == Grey {
		p.CanTurnOn, p.TurnOnWhy = true, st.note
	}
	if len(f.Keys) > 0 {
		p.Sections = sectionsHTMLKeys(text, fileMine, Validate([]byte(text)), featureSections(f), featureKeeps(f))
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
{{range .}}<a class="fbox fbox--{{.Colour}}" href="/feature/{{.ID}}" title="{{.Reason}}"><span class="fbox__name">{{.Name}}{{if .FromImport}} <small class="fbox__imp" title="the import filled this feature">import</small>{{end}}</span><span class="fbox__why">{{.Reason}}</span></a>
{{end}}</aside>{{end}}{{end}}

{{define "feature"}}{{template "headw"}}
{{template "boxcol" boxes}}
<section class="fpage">
<h2>{{.Box.Name}} <span class="fbox-dot fbox--{{.Box.Colour}}">{{.Box.Colour}}</span></h2>
<p class="mut">{{.Box.Reason}}{{if .Box.FromImport}} · filled from the import{{end}}</p>
{{if .Saved}}<p class="ok">Saved to the draft. Nothing is applied: the review is the way out.</p>{{end}}
{{range .Notes}}<p class="bad">{{.}}</p>{{end}}
{{if .Modes}}<h3>Mode</h3><p class="fmodes">{{range .Modes}}{{if .Why}}<span class="fmode fmode--off" title="{{.Why}}">{{.Name}} <small>{{.Why}}</small></span>{{else}}<a class="fmode{{if .Current}} fmode--on{{end}}" href="{{.Href}}">{{.Name}}</a>{{end}} {{end}}</p>
<p class="mut">A mode opens the device form on that style; the boxes follow when the draft is checked there.</p>{{end}}
{{if and .Zones .NICs}}<h3>Each zone on a NIC of this machine</h3>
<form method="post" action="/feature/zones/nics"><table><thead><tr><th>Zone</th><th>NIC</th></tr></thead><tbody>
{{$nics := .NICs}}{{range .Zones}}<tr><td>{{.Name}}</td><td>{{if .Link}}<span class="mut">on the link {{.Link}}</span>{{else}}<select name="nic.{{.Key}}" aria-label="NIC for {{.Name}}"><option value="">{{if .MAC}}(keep){{else}}choose a NIC{{end}}</option>{{$cur := .MAC}}{{range $nics}}<option value="{{.MAC}}"{{if eq .MAC $cur}} selected{{end}}>{{.Name}} · {{.MAC}} · {{if .Carrier}}link{{else}}no link{{end}}</option>{{end}}</select>{{end}}</td></tr>
{{end}}</tbody></table><p><button type="submit" class="p">Bind</button></p></form>{{end}}
{{if .Devices}}<h3>Each zone on a device of the node</h3>
<p class="mut">The device name the node gives each NIC, as <code>ip -br link</code> shows it there. On the node, <code>dmzctl config import</code> or the takeover binds each name to that NIC's MAC: no MAC is typed here.</p>
<form method="post" action="/feature/zones/devices"><table><thead><tr><th>Zone</th><th>Device on the node</th></tr></thead><tbody>
{{range .Devices}}<tr><td>{{.Name}}</td><td>{{if .Link}}<span class="mut">on the link {{.Link}}</span>{{else if .MAC}}<span class="mut">bound by MAC</span>{{else}}<input name="dev.{{.Key}}" value="{{if .Device}}{{.Device}}{{else}}{{.Suggest}}{{end}}" list="devnames" size="12" aria-label="device for {{.Name}}">{{if not .Device}} <span class="mut">suggested, not set yet</span>{{end}}{{end}}</td></tr>
{{end}}</tbody></table><datalist id="devnames">{{range .DevNames}}<option value="{{.}}">{{end}}</datalist>
<p><button type="submit" class="p">Set the devices</button></p></form>{{end}}
{{if .Box.Items}}<ul class="fitems">{{range .Box.Items}}<li>{{.}}</li>{{end}}</ul>{{end}}
{{if .Empty}}<p>There is no draft yet. <a href="/">Start with the device</a>, or <a href="/import">import an OPNsense or pfSense config</a>.</p>
{{else if .CanTurnOn}}<form method="post" action="/feature/{{.Box.ID}}/on"><p><button type="submit" class="p">Turn on</button> <span class="mut">{{.TurnOnWhy}}</span></p></form>
{{else if .Sections}}<form method="post" action="/feature/{{.Box.ID}}">
<div class="secs">{{.Sections}}</div>
<p><button type="submit" class="p">Save to the draft</button></p>
</form>
{{else}}<p class="mut">This feature has no settings to edit yet.</p>{{end}}
<p><a href="/review">The review</a> · <a href="/flow">The steps</a></p>
</section>
{{template "footw"}}{{end}}
`

// featureCSS uses only the design system's tokens (ui/tokens.css): square, a status band on the left (dz-go, dz-alert, dz-signal as a fill, dz-rule), the
// status word in dz-go or dz-alert, grey in dz-ink-2.
const featureCSS = `
.fbox-col{position:fixed;right:var(--space-4);top:72px;width:200px;display:flex;flex-direction:column;gap:var(--space-2);z-index:5;max-height:calc(100vh - 90px);overflow:auto}
.fbox{display:block;border-radius:var(--radius-0);padding:var(--space-2) var(--space-3);text-decoration:none;color:var(--dz-ink);background:var(--dz-panel);border-left:6px solid var(--dz-rule)}
.fbox:hover,.fbox:focus-visible{background:var(--dz-panel-2)}
.fbox__name{display:block;font-weight:600}
.fbox__why{display:block;font-size:.8em;color:var(--dz-ink-2)}
.fbox__imp{font-weight:400;font-size:.75em;color:var(--dz-ink-2);border:1px solid var(--dz-rule);padding:0 var(--space-1)}
.fbox--grey{background:var(--dz-panel-2);color:var(--dz-ink-2)}
.fbox--green{border-left-color:var(--dz-go)}
.fbox--green .fbox__why{color:var(--dz-go)}
.fbox--yellow{border-left-color:var(--dz-signal)}
.fbox--red{border-left-color:var(--dz-alert)}
.fbox--red .fbox__why{color:var(--dz-alert)}
.fbox-dot{font-size:.55em;padding:2px 8px;border-radius:var(--radius-0);vertical-align:middle;background:var(--dz-panel);border-left:6px solid var(--dz-rule)}
.fbox-dot.fbox--green{border-left-color:var(--dz-go);color:var(--dz-go)}
.fbox-dot.fbox--red{border-left-color:var(--dz-alert);color:var(--dz-alert)}
.fbox-dot.fbox--yellow{border-left-color:var(--dz-signal)}
body:has(.fbox-col) main{margin-right:236px}
.fmodes{display:flex;flex-wrap:wrap;gap:var(--space-2)}
.fmode{display:inline-block;padding:var(--space-2) var(--space-3);background:var(--dz-panel);border-radius:var(--radius-0);text-decoration:none;color:var(--dz-ink)}
.fmode--on{background:var(--dz-ink);color:var(--dz-on-ink)}
.fmode--off{background:var(--dz-panel-2);color:var(--dz-ink-2)}
`
