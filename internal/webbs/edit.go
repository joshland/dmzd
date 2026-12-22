// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html/template"
	"net/http"
	"strings"
)

// The whole-file editor (R-WEB-32, Q-WEB-2 option C): the file the migrator made opens here, every section of it in one document the admin can change, with the
// validator's own messages, and saves where the form's save does. With a peer paired there are two files, this node's and the peer's. The text is held in
// memory for the run; it holds no credential (the migrator copies none, R-WEB-16).

// editState is the document the editor holds.
type editState struct {
	YAML, Peer, Report string
	YAMLConv, PeerConv string // the files as converted, kept to show the admin's changes against (R-WEB-44)
}

type editData struct {
	YAML, PeerYAML, Report string
	YAMLConv, PeerConv     string // the converted files (R-WEB-44)
	Paired                 bool
	PeerName               string
	Messages               []string
	Checked, Valid         bool
	Saved, PeerSaved       string
	YAMLOrig, PeerOrig     string   // the text as it was shown: a whole-file text that differs from it wins over the section fields (R-WEB-36)
	Hints                  []string // what to do about the messages (R-WEB-45)
	Notes                  []string // problems in what was posted for a section's text
	mineMsgs, peerMsgs     []string // the validator's messages by file, for the section editors
}

// Sections is the structured editors of this node's file, PeerSections of the peer's (R-WEB-36), with the validator's messages under the section they name.
func (d editData) Sections() template.HTML { return sectionsHTML(d.YAML, fileMine, d.mineMsgs) }

func (d editData) PeerSections() template.HTML {
	return sectionsHTML(d.PeerYAML, filePeer, d.peerMsgs)
}

func (s *Server) editData(st editState) editData {
	d := editData{YAML: st.YAML, Report: st.Report, YAMLConv: st.YAMLConv, PeerConv: st.PeerConv, YAMLOrig: st.YAML, PeerOrig: st.Peer}
	if s.pair != nil {
		if l := s.pair.Link(); l != nil {
			d.Paired, d.PeerName, d.PeerYAML = true, l.Info.Name, st.Peer
		}
	}
	return d
}

func (s *Server) getEdit(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	s.render(w, "edit", s.editData(st))
}

// postEditLoad receives the converted file (and the peer's, and the report) from the import page, on the admin's click, and shows it in the editor.
func (s *Server) postEditLoad(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/import", "Back to the import") {
		return
	}
	st := editState{YAML: r.PostForm.Get("yaml"), Peer: r.PostForm.Get("yaml_peer"), Report: r.PostForm.Get("report")}
	st.YAML, st.Peer = s.importLoaded(st.YAML, st.Peer) // R-WEB-48: mapped onto the device of step 1, a differing value kept as the device has it
	st.YAMLConv, st.PeerConv = st.YAML, st.Peer
	s.mu.Lock()
	s.edit = st
	s.mu.Unlock()
	files := "1"
	if st.Peer != "" {
		files = "2"
	}
	a := s.opt.Activity // the export's file name stays in the browser (R-WEB-16): the server sees only the converted result
	a.Event("import-loaded", "files", files)
	a.Step(StepImported, "")
	if m, rv, un, ok := ReportCounts(st.Report); ok {
		a.Event("conversion-done", "mapped", m, "review", rv, "not_migrated", un)
	} else {
		a.Event("conversion-done", "report", "none")
	}
	a.Step(StepConverted, "")
	if !s.flowFree {
		http.Redirect(w, r, "/flow", http.StatusSeeOther) // the conflicts to answer, or the walk
		return
	}
	http.Redirect(w, r, "/edit", http.StatusSeeOther)
}

// editCheck validates what the editor holds and fills the messages: each file with the rules of the CLI, the peer's named.
func (s *Server) editCheck(d *editData) {
	d.Checked = true
	d.Valid = true
	for _, m := range d.Notes {
		d.Messages = append(d.Messages, m)
		if strings.HasPrefix(m, "peer: ") {
			d.peerMsgs = append(d.peerMsgs, strings.TrimPrefix(m, "peer: "))
		} else {
			d.mineMsgs = append(d.mineMsgs, m)
		}
		d.Valid = false
	}
	if strings.TrimSpace(d.YAML) == "" {
		d.Messages = append(d.Messages, "gateway.yml is empty")
		d.Valid = false
	} else {
		for _, m := range Validate([]byte(d.YAML)) {
			d.Messages = append(d.Messages, m)
			d.mineMsgs = append(d.mineMsgs, m)
			d.Valid = false
		}
	}
	if d.Paired && strings.TrimSpace(d.PeerYAML) != "" {
		for _, m := range Validate([]byte(d.PeerYAML)) {
			d.Messages = append(d.Messages, d.PeerName+": "+m)
			d.peerMsgs = append(d.peerMsgs, m)
			d.Valid = false
		}
	}
	editHints(d, s.opt.Workstation)
}

// editHints says what to do about the messages that have no obvious fix: the MAC placeholders the migrator writes (R-MIG-3) and an HA link with no NIC to
// carry it. On the workstation (R-WEB-70) it names no NIC: this machine's are not the device's.
func editHints(d *editData, workstation bool) {
	if d.Valid {
		return
	}
	all := strings.Join(d.Messages, "\n") + "\n" + d.YAML + "\n" + d.PeerYAML // the validator says "expected MAC like ..." and the placeholder is in the text
	if !strings.Contains(all, "FILL-IN-MAC-OF-") {
		return
	}
	var nics []NIC
	if !workstation {
		nics, _ = ListNICs(importNICRoot)
	}
	var names []string
	for _, n := range nics {
		names = append(names, n.Name+" "+n.MAC)
	}
	list := "no physical interface was found on this machine"
	if workstation {
		list = "this page runs on a workstation, so type the firewall's own MACs (ip -br link on the firewall shows them)"
	} else if len(names) > 0 {
		list = "this machine has " + strings.Join(names, ", ")
	}
	d.Hints = append(d.Hints, "A FILL-IN-MAC-OF-... value is an interface of the old firewall that was not matched to one here. Write the MAC of the interface that takes its place (or choose it in step 2 of the import and convert again); "+list+".")
	if strings.Contains(all, "FILL-IN-MAC-OF-ha0") {
		note := ""
		if len(nics) < 3 && !workstation {
			note = " This machine has fewer than three network interfaces, so a dedicated link has none to use."
		}
		d.Hints = append(d.Hints, "ha0 is the link between the two firewalls; it needs an interface of its own, or a VLAN carried on the LAN interface (Q-WEB-5)."+note+" Choose the link in the HA step of the import and convert again; the pair cannot be saved from this page until ha0 has a MAC or is a VLAN.")
	}
}

func (s *Server) editPosted(w http.ResponseWriter, r *http.Request) (editData, bool) {
	if !s.readForm(w, r, "/edit", "Back to the editor") {
		return editData{}, false
	}
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	st.YAML, st.Peer = r.PostForm.Get("yaml"), r.PostForm.Get("yaml_peer")
	// R-WEB-36: the whole-file text wins when it was changed; otherwise the section fields and section texts are applied to it
	var notes []string
	if r.PostForm.Get("yaml_orig") == st.YAML && st.YAML != "" {
		var n []string
		st.YAML, n = applySections(st.YAML, r.PostForm, fileMine)
		notes = append(notes, n...)
	}
	if r.PostForm.Get("yaml_peer_orig") == st.Peer && st.Peer != "" {
		var n []string
		st.Peer, n = applySections(st.Peer, r.PostForm, filePeer)
		for _, m := range n {
			notes = append(notes, "peer: "+m)
		}
	}
	s.mu.Lock()
	s.edit.YAML, s.edit.Peer = st.YAML, st.Peer // what the admin typed stays in the editor
	s.mu.Unlock()
	d := s.editData(st)
	d.Notes = notes
	return d, true
}

func (s *Server) postEditCheck(w http.ResponseWriter, r *http.Request) {
	d, ok := s.editPosted(w, r)
	if !ok {
		return
	}
	s.editCheck(&d)
	s.render(w, "edit", d)
}

// postEditSave is the editor's save: only a valid document is written, the peer's file first (it is validated again there, and a refusal leaves both nodes as they
// were), then this node's; the console is told as after the form's save.
func (s *Server) postEditSave(w http.ResponseWriter, r *http.Request) {
	d, ok := s.editPosted(w, r)
	if !ok {
		return
	}
	s.editCheck(&d)
	if !d.Valid {
		s.render(w, "edit", d)
		return
	}
	if d.Paired && strings.TrimSpace(d.PeerYAML) != "" {
		resp, err := s.sendPeer([]byte(d.PeerYAML))
		if err != nil {
			d.Valid = false
			d.Messages = append(d.Messages, d.PeerName+" did not take its file: "+err.Error())
			for _, m := range resp.Messages {
				d.Messages = append(d.Messages, d.PeerName+": "+m)
			}
			s.render(w, "edit", d)
			return
		}
		d.PeerSaved = resp.Path
	}
	path, err := s.writeDraft([]byte(d.YAML))
	if err != nil {
		d.Valid = false
		d.Messages = []string{"could not save: " + err.Error()}
		s.render(w, "edit", d)
		return
	}
	d.Saved = path
	s.render(w, "edit", d)
}

const editTmpl = `{{define "edit"}}{{template "head"}}
{{template "boxcol" boxes}}
<section>
<h2>Review and edit</h2>
{{if .Saved}}<p class="ok">Saved. This node's file is at <code>{{.Saved}}</code>.</p>
{{if .PeerSaved}}<p class="ok"><b>{{.PeerName}}</b> took its own file and saved it at <code>{{.PeerSaved}}</code> on that node; its console offers the install.</p>{{end}}
<p>Back on the console, confirm whether to install it and take the machine over. Then close this page.</p>
{{else}}
{{if not .YAML}}<p>Nothing is loaded. <a href="/import">Import an OPNsense or pfSense config</a> and choose <i>Review and edit in webbs</i>, or paste a <code>gateway.yml</code> here.</p>
{{else}}<p class="mut">The whole converted configuration is here. Change what you need, then <b>Check</b>; <b>Save</b> writes it only when it is valid.</p>{{end}}
{{if .Report}}<details><summary>Migration report: what was mapped, what needs a decision, what was not migrated</summary><pre>{{.Report}}</pre></details>{{end}}
<form method="post" action="/edit/check" id="ef">
<h3>gateway.yml{{if .Paired}} for this firewall{{end}}</h3>
<input type="hidden" name="yaml_orig" value="{{.YAMLOrig}}"><input type="hidden" name="yaml_peer_orig" value="{{.PeerOrig}}">
<div class="secs" id="sections-m">{{.Sections}}</div>
<details class="rawall"><summary>The whole file as text (changing it here replaces the sections above)</summary>
<textarea name="yaml" rows="28" class="yamlbox" spellcheck="false" aria-label="gateway.yml">{{.YAML}}</textarea></details>
{{if .Paired}}<h3>gateway.yml for {{.PeerName}}</h3>
<div class="secs" id="sections-p">{{.PeerSections}}</div>
<details class="rawall"><summary>The whole file for {{.PeerName}} as text</summary>
<textarea name="yaml_peer" rows="28" class="yamlbox" spellcheck="false" aria-label="gateway.yml for {{.PeerName}}">{{.PeerYAML}}</textarea></details>{{end}}
{{if .HasConv}}<details class="diffv" id="diff-m"{{if .Diff}} open{{end}}><summary>Changes against the converted file{{if .Paired}} for this firewall{{end}}</summary>
{{if .Diff}}<pre class="diff">{{.Diff}}</pre>{{else}}<p class="mut">No changes: the file is as converted.</p>{{end}}</details>{{end}}
{{if and .Paired .PeerConv}}<details class="diffv" id="diff-p"{{if .PeerDiff}} open{{end}}><summary>Changes against the converted file for {{.PeerName}}</summary>
{{if .PeerDiff}}<pre class="diff">{{.PeerDiff}}</pre>{{else}}<p class="mut">No changes: the file is as converted.</p>{{end}}</details>{{end}}
{{if .Checked}}{{if .Valid}}<p class="ok">Valid: the validator finds nothing wrong.</p>{{else}}<p class="bad">Not valid yet:</p><ul>{{range .Messages}}<li>{{.}}</li>{{end}}</ul>{{range .Hints}}<p class="mut"><b>What to do:</b> {{.}}</p>{{end}}{{end}}{{end}}
<p><button type="submit" id="edit-check">Check</button> <button type="submit" formaction="/edit/save" class="p" id="edit-save">Save</button> <a href="/import" class="mut">Back to the import</a> <a href="/" class="mut">Provisioning form</a></p>
</form>
{{end}}
</section>
{{template "foot"}}{{end}}`

const editCSS = `
/* the whole-file editor (R-WEB-32) */
.yamlbox { width: 100%; font-family: var(--font-mono); font-size: 13px; line-height: 20px; }
/* the section editors (R-WEB-36): a tinted block per section; a section the validator names gets the X */
details.sec { background: var(--dz-panel); margin: 0 0 var(--space-2); padding: 0 var(--space-5); }
details.sec[open] { padding-bottom: var(--space-4); }
details.sec > summary { padding: var(--space-3) 0; font-size: 13px; line-height: 16px; letter-spacing: 0.06em; color: var(--dz-ink); }
details.secbad > summary { color: var(--dz-alert); }
details.secbad > summary::after { content: " \00D7"; font-weight: 700; }
.fld { display: flex; gap: var(--space-3); align-items: center; margin: var(--space-2) 0; }
.fld > span { min-width: 11em; font-size: 11px; line-height: 14px; font-weight: 700; letter-spacing: 0.08em; text-transform: uppercase; color: var(--dz-ink-2); }
.fld input, .fld textarea { flex: 1; font-family: var(--font-mono); font-size: 13px; min-height: 32px; }
fieldset.sub { margin: var(--space-2) 0; }
.tbl th, .tbl td { font-size: 13px; }
.tbl td input[type=text] { width: 100%; font-family: var(--font-mono); font-size: 13px; min-height: 32px; }
pre.diff { overflow-x: auto; }
details.rawsec, details.rawall { margin-top: var(--space-2); }
`
