// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/fwedit"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"net/http"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
)

// The firewall rules and aliases by id (R-FW-60, Q-FW-21 A). A read answers with the document's lists and the document's hash; a change is a
// review, as the home sections' (R-API-26): the server edits the document it holds, keeping every other line and comment, validates and plans it,
// and answers with the document and the plan. The page applies it with POST /v1/apply and keeps it with POST /v1/confirm, as any other change.
const (
	FwRulesPath  = "/v1/firewall/rules"
	FwEditPath   = "/v1/firewall/edit"
	FwExpandPath = "/v1/firewall/expand"
)

// FwListView is the answer of GET /v1/firewall/rules: the entries as the document writes them, and one list per interface as `dmzctl fw
// rules` shows it (R-FW-57): the fixed rows, the user rules with their ids, the presets with their origin, the default. Lists is absent when
// the document on disk does not resolve.
type FwListView struct {
	Base    string            `json:"base"`
	Rules   []json.RawMessage `json:"rules"`
	Aliases []json.RawMessage `json:"aliases"`
	Groups  json.RawMessage   `json:"groups,omitempty"`
	Lists   []model.IfaceList `json:"lists,omitempty"`
}

// FwEditRequest is the body of POST /v1/firewall/edit.
type FwEditRequest struct {
	Base  string          `json:"base"`            // the SHA-256 of the document the page read
	Kind  string          `json:"kind"`            // rule or alias
	Op    string          `json:"op"`              // add, change, move or delete
	ID    string          `json:"id,omitempty"`    // the rule's id or the alias's name (change, move, delete)
	Value json.RawMessage `json:"value,omitempty"` // the entry (add, change)
	At    *int            `json:"at,omitempty"`    // the position, from 0 (move; add: the end when absent)
}

// FwEditView is the answer of POST /v1/firewall/edit.
type FwEditView struct {
	Document string            `json:"document"`
	Plan     *apply.ChangePlan `json:"plan"`
	ID       string            `json:"id"` // the entry's id (a rule added without one gets r-<8 hex>)
}

// FwRequestError is an edit the document cannot take as asked (no such id, an id in use, a bad position).
type FwRequestError struct{ Msg string }

func (e *FwRequestError) Error() string { return e.Msg }

func (s *Service) fwDoc() ([]byte, *config.Map, error) {
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, nil, err
	}
	v, err := config.Parse(cur)
	if err != nil {
		return nil, nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	m, ok := v.(*config.Map)
	if !ok {
		return nil, nil, &InvalidError{[]string{"config must be a YAML mapping"}}
	}
	return cur, m, nil
}

// fwEntries are the document's firewall.<key> entries as JSON, keys in the document's order.
func fwEntries(doc *config.Map, key string) []json.RawMessage {
	out := []json.RawMessage{}
	l, _ := valueAt(doc, []string{"firewall", key}).([]any)
	for _, e := range l {
		var b bytes.Buffer
		writeJSON(&b, e)
		out = append(out, json.RawMessage(b.Bytes()))
	}
	return out
}

// entryID is a rule's id or an alias's name.
func entryID(kind string, raw json.RawMessage) string {
	var e struct {
		ID   any `json:"id"`
		Name any `json:"name"`
	}
	_ = json.Unmarshal(raw, &e)
	v := e.ID
	if kind == "alias" {
		v = e.Name
	}
	if s, ok := v.(string); ok {
		return s
	}
	return ""
}

// FwList is GET /v1/firewall/rules.
func (s *Service) FwList() (*FwListView, error) {
	cur, doc, err := s.fwDoc()
	if err != nil {
		return nil, err
	}
	v := &FwListView{Base: homeBase(cur), Rules: fwEntries(doc, "rules"), Aliases: fwEntries(doc, "aliases")}
	if g := valueAt(doc, []string{"firewall", "groups"}); g != nil {
		var b bytes.Buffer
		writeJSON(&b, g)
		v.Groups = b.Bytes()
	}
	if m, err := s.currentModel(); err == nil {
		v.Lists = m.RuleLists()
	}
	return v, nil
}

// FwEdit is POST /v1/firewall/edit.
func (s *Service) FwEdit(ctx context.Context, req FwEditRequest) (*FwEditView, error) {
	if err := managed.Refuse(s.Root, "a change from this page"); err != nil { // R-CLI-57
		return nil, &FwRequestError{err.Error()}
	}
	cur, doc, err := s.fwDoc()
	if err != nil {
		return nil, err
	}
	if req.Base != homeBase(cur) {
		return nil, &HomeConflictError{}
	}
	key := map[string]string{"rule": "rules", "alias": "aliases"}[req.Kind]
	if key == "" {
		return nil, &FwRequestError{"kind must be rule or alias"}
	}
	list := fwEntries(doc, key)
	find := func(id string) int {
		for i, e := range list {
			if id != "" && entryID(req.Kind, e) == id {
				return i
			}
		}
		return -1
	}
	object := func() (map[string]json.RawMessage, error) {
		var o map[string]json.RawMessage
		if err := json.Unmarshal(req.Value, &o); err != nil || o == nil {
			return nil, &FwRequestError{"value must be a JSON object: the entry as the document writes it"}
		}
		return o, nil
	}
	id := req.ID
	switch req.Op {
	case "add":
		if _, err := object(); err != nil {
			return nil, err
		}
		val := req.Value
		id = entryID(req.Kind, val)
		if id == "" && req.Kind == "rule" { // R-FW-54: the API gives a rule a stable id
			b := make([]byte, 4)
			_, _ = rand.Read(b)
			id = "r-" + hex.EncodeToString(b)
			val = withID(val, id)
		}
		if id != "" && find(id) >= 0 {
			return nil, &FwRequestError{fmt.Sprintf("%s %s is already in the document", req.Kind, id)}
		}
		at := len(list)
		if req.At != nil {
			at = *req.At
		}
		if at < 0 || at > len(list) {
			return nil, &FwRequestError{fmt.Sprintf("at must be 0 to %d", len(list))}
		}
		list = append(list[:at], append([]json.RawMessage{val}, list[at:]...)...)
	case "change", "move", "delete":
		i := find(req.ID)
		if i < 0 {
			return nil, &FwRequestError{fmt.Sprintf("no %s %q in the document", req.Kind, req.ID)}
		}
		switch req.Op {
		case "change":
			if _, err := object(); err != nil {
				return nil, err
			}
			val := req.Value
			if nid := entryID(req.Kind, val); nid == "" {
				if req.Kind == "rule" {
					val = withID(val, req.ID) // the id is kept
				}
			} else if nid != req.ID {
				return nil, &FwRequestError{"change keeps the id: delete and add to rename"}
			}
			list[i] = val
		case "move":
			if req.At == nil || *req.At < 0 || *req.At >= len(list) {
				return nil, &FwRequestError{fmt.Sprintf("at must be 0 to %d", len(list)-1)}
			}
			e := list[i]
			list = append(list[:i], list[i+1:]...)
			list = append(list[:*req.At], append([]json.RawMessage{e}, list[*req.At:]...)...)
		case "delete":
			list = append(list[:i], list[i+1:]...)
		}
	default:
		return nil, &FwRequestError{"op must be add, change, move or delete"}
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for i, e := range list {
		if i > 0 {
			buf.WriteByte(',')
		}
		buf.Write(e)
	}
	buf.WriteByte(']')
	out, err := spliceDoc(cur, []string{"firewall", key}, buf.Bytes())
	if err != nil {
		return nil, err
	}
	if errs := s.Validate(out); len(errs) > 0 {
		return nil, &InvalidError{errs}
	}
	if err := s.checkProtected(ScopeOf(ctx), out); err != nil {
		return nil, err
	}
	cp, err := s.Plan(ctx, out)
	if err != nil {
		return nil, err
	}
	return &FwEditView{Document: string(out), Plan: cp, ID: id}, nil
}

// FwExpandRequest is the body of POST /v1/firewall/expand (R-FW-58): a preset key and, optionally, one zone.
type FwExpandRequest struct {
	Base string `json:"base"`
	Key  string `json:"key"`            // local_ports or lan_to_local
	Zone string `json:"zone,omitempty"` // one zone, by its name; every zone when absent
}

// FwExpandView is the answer of POST /v1/firewall/expand: the edited document, its plan and the summary `dmzctl fw preset expand` prints.
type FwExpandView struct {
	Document string            `json:"document"`
	Plan     *apply.ChangePlan `json:"plan"`
	Summary  string            `json:"summary"`
}

// FwExpand is POST /v1/firewall/expand (R-FW-58): `dmzctl fw preset expand` as a review. The expansion runs on a parsed copy; the subtrees it
// changed (firewall.rules, firewall.local_ports, each zone's to_local) are put back into the document, keeping every other line and comment.
// A preset that does not expand is refused with the reason (400).
func (s *Service) FwExpand(ctx context.Context, req FwExpandRequest) (*FwExpandView, error) {
	if err := managed.Refuse(s.Root, "a change from this page"); err != nil { // R-CLI-57
		return nil, &FwRequestError{err.Error()}
	}
	cur, doc, err := s.fwDoc()
	if err != nil {
		return nil, err
	}
	if req.Base != homeBase(cur) {
		return nil, &HomeConflictError{}
	}
	after := config.Clone(doc).(*config.Map)
	summary, err := fwedit.Expand(after, req.Key, req.Zone)
	if err != nil {
		return nil, &FwRequestError{err.Error()}
	}
	js := func(v any) []byte {
		var b bytes.Buffer
		if v == nil {
			return []byte("null")
		}
		writeJSON(&b, v)
		return b.Bytes()
	}
	out := cur
	for _, path := range [][]string{{"firewall", "rules"}, {"firewall", "local_ports"}} {
		if a := js(valueAt(after, path)); !bytes.Equal(a, js(valueAt(doc, path))) {
			if out, err = spliceDoc(out, path, a); err != nil {
				return nil, err
			}
		}
	}
	before, now := homeLans(valueAt(doc, []string{"lan"})), homeLans(valueAt(after, []string{"lan"}))
	for i := range now {
		if i >= len(before) {
			break
		}
		b, _ := before[i].Get("to_local")
		a, _ := now[i].Get("to_local")
		if bytes.Equal(js(a), js(b)) {
			continue
		}
		if l, ok := a.([]any); ok && len(l) == 0 { // an empty to_local cannot be written back here: absent means the default services, dns among them
			return nil, &FwRequestError{"expanding leaves network " + homeZoneName(now[i]) + " with an empty to_local: use dmzctl fw preset expand"}
		}
		if out, err = spliceDoc(out, []string{"lan", "[" + homeZoneName(now[i]) + "]", "to_local"}, js(a)); err != nil {
			return nil, err
		}
	}
	if errs := s.Validate(out); len(errs) > 0 {
		return nil, &InvalidError{errs}
	}
	if err := s.checkProtected(ScopeOf(ctx), out); err != nil {
		return nil, err
	}
	cp, err := s.Plan(ctx, out)
	if err != nil {
		return nil, err
	}
	return &FwExpandView{Document: string(out), Plan: cp, Summary: summary}, nil
}

// withID puts "id" first in a JSON object, keeping the order of the rest.
func withID(val json.RawMessage, id string) json.RawMessage {
	b := bytes.TrimSpace(val)
	idj, _ := json.Marshal(id)
	rest := bytes.TrimSpace(b[1:])
	sep := ","
	if len(rest) > 0 && rest[0] == '}' {
		sep = ""
	}
	return json.RawMessage(append(append([]byte(`{"id":`), idj...), append([]byte(sep), rest...)...))
}

func fwRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte, fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("GET "+FwRulesPath, func(w http.ResponseWriter, r *http.Request) {
		v, err := s.FwList()
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, v)
	})
	mux.HandleFunc("GET "+FwRulesPath+"/{id}", func(w http.ResponseWriter, r *http.Request) {
		v, err := s.FwList()
		if err != nil {
			fail(w, err)
			return
		}
		for _, e := range v.Rules {
			if entryID("rule", e) == r.PathValue("id") {
				reply(w, 200, map[string]any{"base": v.Base, "rule": e})
				return
			}
		}
		reply(w, http.StatusNotFound, map[string]any{"error": "no rule " + r.PathValue("id")})
	})
	mux.HandleFunc("POST "+FwExpandPath, func(w http.ResponseWriter, r *http.Request) { // R-FW-58: scope plan, as a review
		var req FwExpandRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		v, err := s.FwExpand(r.Context(), req)
		var hc *HomeConflictError
		var fr *FwRequestError
		switch {
		case errors.As(err, &hc):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "stale": true})
		case errors.As(err, &fr):
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			reply(w, 200, v)
		}
	})
	mux.HandleFunc("POST "+FwEditPath, func(w http.ResponseWriter, r *http.Request) { // scope plan, as a review
		var req FwEditRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		v, err := s.FwEdit(r.Context(), req)
		var hc *HomeConflictError
		var fr *FwRequestError
		switch {
		case errors.As(err, &hc):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "stale": true})
		case errors.As(err, &fr):
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			reply(w, 200, v)
		}
	})
}
