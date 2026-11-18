// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"net/http"
	"strings"
)

// The whole-file editor (R-WEB-32, Q-WEB-2 option C): the file the migrator made opens here, every section of it in one document the admin can change, with the
// validator's own messages, and saves where the form's save does. With a peer paired there are two files, this node's and the peer's. The text is held in
// memory for the run; it holds no credential (the migrator copies none, R-WEB-16).

// editState is the document the editor holds.
type editState struct {
	YAML, Peer, Report string
}

type editData struct {
	YAML, PeerYAML, Report string
	Paired                 bool
	PeerName               string
	Messages               []string
	Checked, Valid         bool
	Saved, PeerSaved       string
}

func (s *Server) editData(st editState) editData {
	d := editData{YAML: st.YAML, Report: st.Report}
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
	if err := r.ParseForm(); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	st := editState{YAML: r.PostForm.Get("yaml"), Peer: r.PostForm.Get("yaml_peer"), Report: r.PostForm.Get("report")}
	s.mu.Lock()
	s.edit = st
	s.mu.Unlock()
	http.Redirect(w, r, "/edit", http.StatusSeeOther)
}

// editCheck validates what the editor holds and fills the messages: each file with the rules of the CLI, the peer's named.
func (s *Server) editCheck(d *editData) {
	d.Checked = true
	d.Valid = true
	if strings.TrimSpace(d.YAML) == "" {
		d.Messages = append(d.Messages, "gateway.yml is empty")
		d.Valid = false
	} else {
		for _, m := range Validate([]byte(d.YAML)) {
			d.Messages = append(d.Messages, m)
			d.Valid = false
		}
	}
	if d.Paired && strings.TrimSpace(d.PeerYAML) != "" {
		for _, m := range Validate([]byte(d.PeerYAML)) {
			d.Messages = append(d.Messages, d.PeerName+": "+m)
			d.Valid = false
		}
	}
}

func (s *Server) editPosted(r *http.Request) (editData, bool) {
	if err := r.ParseForm(); err != nil {
		return editData{}, false
	}
	s.mu.Lock()
	st := s.edit
	s.mu.Unlock()
	st.YAML, st.Peer = r.PostForm.Get("yaml"), r.PostForm.Get("yaml_peer")
	s.mu.Lock()
	s.edit.YAML, s.edit.Peer = st.YAML, st.Peer // what the admin typed stays in the editor
	s.mu.Unlock()
	return s.editData(st), true
}

func (s *Server) postEditCheck(w http.ResponseWriter, r *http.Request) {
	d, ok := s.editPosted(r)
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.editCheck(&d)
	s.render(w, "edit", d)
}

// postEditSave is the editor's save: only a valid document is written, the peer's file first (it is validated again there, and a refusal leaves both nodes as they
// were), then this node's; the console is told as after the form's save.
func (s *Server) postEditSave(w http.ResponseWriter, r *http.Request) {
	d, ok := s.editPosted(r)
	if !ok {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	s.editCheck(&d)
	if !d.Valid {
		s.render(w, "edit", d)
		return
	}
	if d.Paired && strings.TrimSpace(d.PeerYAML) != "" {
		resp, err := s.pair.Link().Send([]byte(d.PeerYAML))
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
<textarea name="yaml" rows="28" class="yamlbox" spellcheck="false" aria-label="gateway.yml">{{.YAML}}</textarea>
{{if .Paired}}<h3>gateway.yml for {{.PeerName}}</h3>
<textarea name="yaml_peer" rows="28" class="yamlbox" spellcheck="false" aria-label="gateway.yml for {{.PeerName}}">{{.PeerYAML}}</textarea>{{end}}
{{if .Checked}}{{if .Valid}}<p class="ok">Valid: the validator finds nothing wrong.</p>{{else}}<p class="bad">Not valid yet:</p><ul>{{range .Messages}}<li>{{.}}</li>{{end}}</ul>{{end}}{{end}}
<p><button type="submit">Check</button> <button type="submit" formaction="/edit/save" class="p">Save</button> <a href="/import" class="mut">Back to the import</a> <a href="/" class="mut">Provisioning form</a></p>
</form>
{{end}}
</section>
{{template "foot"}}{{end}}`

const editCSS = `
/* the whole-file editor (R-WEB-32) */
.yamlbox { width: 100%; box-sizing: border-box; font-family: ui-monospace, monospace; font-size: 13px; }
`
