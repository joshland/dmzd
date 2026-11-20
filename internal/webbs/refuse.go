// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
)

// Body limits per route (R-WEB-45). A form of the guided pages is small; the editor posts the converted file of each node, a copy of each to detect edits, the
// section texts and the report, so its routes get a large, documented cap. The export itself is converted in the browser and is never posted (R-WEB-16).
const (
	formBodyLimit = 64 << 10 // every route that is not listed below
	editBodyLimit = 32 << 20 // /edit/load, /edit/check, /edit/save
	peerBodyLimit = 8 << 20  // the pairing channel's draft: one node's whole gateway.yml as JSON
)

// bodyLimit is the largest body a route accepts.
func bodyLimit(path string) int64 {
	switch path {
	case "/edit/load", "/edit/check", "/edit/save":
		return editBodyLimit
	}
	return formBodyLimit
}

func humanBytes(n int64) string {
	if n >= 1<<20 {
		return strconv.FormatInt(n>>20, 10) + " MiB"
	}
	return strconv.FormatInt(n>>10, 10) + " KiB"
}

// statusWriter keeps the status and the short reason of a response for the log (R-WEB-45).
type statusWriter struct {
	http.ResponseWriter
	code   int
	reason string
}

func (w *statusWriter) WriteHeader(c int) {
	if w.code == 0 {
		w.code = c
	}
	w.ResponseWriter.WriteHeader(c)
}

func (w *statusWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	return w.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach the connection.
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logStatus writes one log line for a response that is neither a success nor a redirect: route, status and a short reason. No form value, secret or config
// text is ever in it (R-WEB-45).
func (s *Server) logStatus(r *http.Request, w *statusWriter) {
	if w.code < 400 {
		return
	}
	reason := w.reason
	if reason == "" {
		reason = http.StatusText(w.code)
	}
	s.opt.Activity.Event("http-refused", "method", r.Method, "route", r.URL.Path, "status", strconv.Itoa(w.code), "reason", reason)
}

// refuse answers with a page that says what is wrong and what to do (R-WEB-45), never a bare status text.
func (s *Server) refuse(w http.ResponseWriter, code int, what, todo, backHref, backText string) {
	if sw, ok := w.(*statusWriter); ok {
		sw.reason = what
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_ = pages.ExecuteTemplate(w, "refused", map[string]any{"Code": code, "What": what, "Todo": todo, "Href": backHref, "Text": backText})
}

// readForm parses the posted form. When it cannot (a body over the route's cap, a damaged one) it renders the refusal page and returns false.
func (s *Server) readForm(w http.ResponseWriter, r *http.Request, backHref, backText string) bool {
	err := r.ParseForm()
	if err == nil {
		return true
	}
	var mb *http.MaxBytesError
	if errors.As(err, &mb) {
		s.refuse(w, http.StatusRequestEntityTooLarge,
			fmt.Sprintf("What this page sent is larger than the %s this page accepts.", humanBytes(mb.Limit)),
			"Nothing was changed. Remove what you do not need (a very long pasted section, for example) and try again, or edit the saved file on the node itself.", backHref, backText)
		return false
	}
	s.refuse(w, http.StatusBadRequest, "The form could not be read ("+strings.TrimSpace(firstLine(err.Error()))+").",
		"Nothing was changed. Go back and send the page again; if it keeps happening, reload the page first.", backHref, backText)
	return false
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

const refusedTmpl = `{{define "refused"}}{{template "head"}}
<section>
<h2>This could not be done ({{.Code}})</h2>
<p class="bad">{{.What}}</p>
<p>{{.Todo}}</p>
{{if .Href}}<p><a href="{{.Href}}">{{.Text}}</a></p>{{end}}
</section>
{{template "foot"}}{{end}}`
