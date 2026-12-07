// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/certpin"
)

// R-WEB-73 (Q-WEB-11 option B): while provisioning, the page applies this node's document through the daemon's provisioning listener with the unit's apply
// token (R-SEC-48), and confirms or rolls it back. The daemon validates, applies under its rollback window and writes node.yml and dmzd.yml at the confirm.

// DefaultAPICert is the certificate the provisioning listener serves, pinned by the page (R-WEB-73).
const DefaultAPICert = "/etc/dmz/api.crt"

// applyPending is the apply that waits for its confirm.
type applyPending struct {
	ID       string    `json:"id"`
	Deadline time.Time `json:"deadline"`
}

func (s *Server) canApply() bool { return s.opt.ApplyAPI != "" && s.opt.ApplyToken != "" }

// apiCall does one POST to the provisioning listener, the certificate pinned; a refusal of the daemon is an error that carries its text.
func (s *Server) apiCall(path string, in, out any) error {
	return s.apiDo(http.MethodPost, path, in, out)
}

// apiDo is apiCall with the method given.
func (s *Server) apiDo(method, path string, in, out any) error {
	certFile := s.opt.APICert
	if certFile == "" {
		certFile = DefaultAPICert
	}
	pin, err := certpin.FromFile(certFile)
	if err != nil {
		return fmt.Errorf("the API certificate cannot be read (%v)", err)
	}
	var raw json.RawMessage
	code, err := call(pinnedClient(pin, nil), method, strings.TrimRight(s.opt.ApplyAPI, "/")+path, s.opt.ApplyToken, in, &raw)
	if err != nil {
		return fmt.Errorf("the daemon did not answer (%v)", err)
	}
	if code/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error == "" {
			e.Error = fmt.Sprintf("status %d", code)
		}
		return errors.New(e.Error)
	}
	if out != nil && len(raw) > 0 {
		return json.Unmarshal(raw, out)
	}
	return nil
}

func (s *Server) postReviewApply(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	if !s.canApply() {
		s.refuse(w, http.StatusConflict, "This page cannot apply: it runs without the provisioning apply token.", "Nothing was applied. Save the file and apply it at the console, or start provisioning (dmzctl provision start).", "/review", "Back to the review")
		return
	}
	p := s.reviewPage()
	s.refusals(&p, "applied")
	if len(p.Messages) > 0 {
		s.render(w, "review", p)
		return
	}
	s.mu.Lock()
	doc := s.edit.YAML
	s.mu.Unlock()
	if strings.TrimSpace(doc) == "" {
		doc = s.draftText()
	}
	var out struct {
		Pending applyPending `json:"pending"`
		Report  struct {
			NonFatal []string `json:"non_fatal"`
		} `json:"report"`
	}
	err := s.apiCall("/v1/apply", map[string]any{"document": doc, "node_writable": true}, &out)
	s.opt.Activity.Event("provision-apply", "ok", yesNo(err == nil))
	if err != nil {
		p.Messages = append(p.Messages, "The daemon did not apply it: "+err.Error())
		s.render(w, "review", p)
		return
	}
	s.mu.Lock()
	s.pending = &out.Pending
	s.mu.Unlock()
	p = s.reviewPage()
	p.Applied = append([]string{"Applied. Confirm before the deadline, or the box rolls back by itself."}, out.Report.NonFatal...)
	s.render(w, "review", p)
}

func (s *Server) postReviewConfirm(w http.ResponseWriter, r *http.Request) { s.endPending(w, r, true) }

func (s *Server) postReviewRollback(w http.ResponseWriter, r *http.Request) {
	s.endPending(w, r, false)
}

// endPending confirms or rolls back the apply that waits.
func (s *Server) endPending(w http.ResponseWriter, r *http.Request, confirm bool) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	s.mu.Lock()
	pend := s.pending
	s.mu.Unlock()
	if !s.canApply() || pend == nil {
		s.refuse(w, http.StatusConflict, "There is no apply waiting for its confirm.", "Nothing was changed.", "/review", "Back to the review")
		return
	}
	var err error
	what := "Confirmed: node.yml and dmzd.yml are written and the configuration stays."
	if confirm {
		err = s.apiCall("/v1/confirm", map[string]any{"id": pend.ID}, nil)
	} else {
		what = "Rolled back: the box is as it was before the apply."
		err = s.apiCall("/v1/rollback", map[string]any{}, nil)
	}
	s.opt.Activity.Event("provision-confirm", "confirm", yesNo(confirm), "ok", yesNo(err == nil))
	p := s.reviewPage()
	if err != nil {
		p.Messages = append(p.Messages, "The daemon refused: "+err.Error())
		s.render(w, "review", p)
		return
	}
	s.mu.Lock()
	s.pending = nil
	s.mu.Unlock()
	p = s.reviewPage()
	p.Applied = []string{what}
	s.render(w, "review", p)
}

// postReviewSecret is Q-SEC-8 A on the device (R-WEB-71): the page sends one secret's value to the daemon's provisioning listener, which writes it for
// a key the configuration on the box names. The value is in no log, no page and no file of webbs; only that the key was set (or why not) is shown.
func (s *Server) postReviewSecret(w http.ResponseWriter, r *http.Request) {
	if !s.readForm(w, r, "/review", "Back to the review") {
		return
	}
	key := r.PostFormValue("key")
	value := r.PostFormValue("value")
	r.PostForm.Del("value")
	if !s.canApply() {
		s.refuse(w, http.StatusConflict, "This page cannot set a secret: it runs without the provisioning apply token.", "Nothing was written. Set it at the console with sudo dmzctl secret set PATH.", "/review", "Back to the review")
		return
	}
	p := s.reviewPage()
	known := false
	for _, st := range p.States {
		known = known || (st.Key == key && key != "")
	}
	switch {
	case !known:
		p.Messages = append(p.Messages, "The configuration names no secret with that key; nothing was written.")
	case strings.TrimSpace(value) == "":
		p.Messages = append(p.Messages, "The value is empty; nothing was written.")
	default:
		err := s.apiDo(http.MethodPut, "/v1/secrets/"+url.PathEscape(key), map[string]any{"value": value, "force": false}, nil)
		value = ""
		s.opt.Activity.Event("provision-secret", "key", key, "ok", yesNo(err == nil))
		p = s.reviewPage()
		if err != nil {
			p.Messages = append(p.Messages, "The daemon did not write "+key+": "+err.Error()+". A key is known to the daemon once the configuration that names it is applied and confirmed.")
		} else {
			p.Applied = []string{key + " is set. Apply again so the services that read it pick it up."}
		}
	}
	s.render(w, "review", p)
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
