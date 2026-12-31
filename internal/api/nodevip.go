// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Q-WEB-16 point 6, R-API-30: a change of the VIPs (ha.vip, the pair's shared ha_shared since R-CFG-66) made in the page goes to both nodes of the pair. The peer is asked to
// put the same ha.vip into its own document, plan it at the review, and apply it right after this node's apply under the same rollback window; a confirm
// confirms the peer first, a rollback rolls both back. Contract: docs/contracts/peer-sync.md, "The VIPs from the page".
const (
	PeerVIPPlanPath  = "/v1/node/vip/plan"
	PeerVIPApplyPath = "/v1/node/vip/apply"
)

// PeerVIPRequest is the body of the two peer routes: the ha.vip section as the page sent it, and the rollback window.
type PeerVIPRequest struct {
	VIP           json.RawMessage `json:"vip"`
	WindowMinutes int             `json:"window_minutes,omitempty"`
}

// PeerVIPError is a VIP change that cannot go to both nodes.
type PeerVIPError struct{ Msg string }

func (e *PeerVIPError) Error() string { return e.Msg }

// vipSection is the ha.vip value of a document, as JSON.
func vipSection(doc []byte) (json.RawMessage, error) {
	v, err := config.Parse(doc)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	writeJSON(&buf, valueAt(v, []string{"ha", "vip"}))
	return buf.Bytes(), nil
}

// changesVIP reports whether a document changes ha.vip against the one on disk. The VIPs are shared (dmzd.yml's ha_shared, R-CFG-66, Q-CFG-18), not a
// node key, so the merged documents' ha.vip are compared.
func (s *Service) changesVIP(doc []byte) bool {
	a, e1 := vipSection(docOnDisk(s.configPath()))
	b, e2 := vipSection(doc)
	return e1 == nil && e2 == nil && !bytes.Equal(a, b)
}

// peerVIPDoc is this node's document with the peer's ha.vip put in: what the peer routes plan and apply.
func (s *Service) peerVIPDoc(r PeerVIPRequest) ([]byte, error) {
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	doc, err := HomeSplice(cur, map[string]json.RawMessage{"ha.vip": r.VIP})
	if err != nil {
		return nil, err
	}
	if errs := s.Validate(doc); len(errs) > 0 {
		return nil, &InvalidError{errs}
	}
	return doc, nil
}

// peerVIPPlan asks the peer to plan the VIPs of doc (the review): an unreachable peer, or a peer whose plan fails, refuses the change.
func (s *Service) peerVIPPlan(ctx context.Context, doc []byte) (*apply.ChangePlan, error) {
	vip, err := vipSection(doc)
	if err != nil {
		return nil, err
	}
	pc, err := s.peer()
	if err != nil {
		return nil, &PeerVIPError{"the VIPs are changed on both nodes and the peer is not known here: " + err.Error()}
	}
	var cp apply.ChangePlan
	if err := pc.Do(ctx, "POST", PeerVIPPlanPath, PeerVIPRequest{VIP: vip}, &cp); err != nil {
		return nil, &PeerVIPError{"the VIPs are changed on both nodes, and the peer cannot take them: " + err.Error()}
	}
	if cp.Error != "" {
		return nil, &PeerVIPError{"the VIPs are changed on both nodes, and the peer's plan fails: " + cp.Error}
	}
	return &cp, nil
}

// peerVIPApply applies the VIPs of doc on the peer under the window; its pending apply is kept for the confirm and the rollback.
func (s *Service) peerVIPApply(ctx context.Context, doc []byte, window int) error {
	vip, err := vipSection(doc)
	if err != nil {
		return err
	}
	pc, err := s.peer()
	if err != nil {
		return err
	}
	var ap struct {
		Pending *apply.Pending `json:"pending"`
	}
	if err := pc.Do(ctx, "POST", PeerVIPApplyPath, PeerVIPRequest{VIP: vip, WindowMinutes: window}, &ap); err != nil {
		return err
	}
	if ap.Pending == nil {
		return errors.New("the peer applied but reported no pending apply to confirm")
	}
	s.mu.Lock()
	s.peerPending = ap.Pending.ID
	s.mu.Unlock()
	return nil
}

// takePeerPending is the peer's pending VIP apply, cleared.
func (s *Service) takePeerPending() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	id := s.peerPending
	s.peerPending = ""
	return id
}

// confirmPeer confirms the peer's pending VIP apply, before this node's confirm: a peer that cannot confirm leaves both nodes to their timers.
func (s *Service) confirmPeer(ctx context.Context) error {
	s.mu.Lock()
	id := s.peerPending
	s.mu.Unlock()
	if id == "" {
		return nil
	}
	pc, err := s.peer()
	if err == nil {
		err = pc.Do(ctx, "POST", "/v1/confirm", map[string]string{"id": id}, nil)
	}
	if err != nil {
		return fmt.Errorf("the peer's confirm of the VIPs failed, so this node is not confirmed either; both roll back when the window ends: %w", err)
	}
	s.takePeerPending()
	return nil
}

// rollbackPeer rolls the peer's pending VIP apply back (best effort: its own timer does it otherwise).
func (s *Service) rollbackPeer(ctx context.Context) {
	if id := s.takePeerPending(); id != "" {
		if pc, err := s.peer(); err == nil {
			_ = pc.Do(ctx, "POST", "/v1/rollback", nil, nil)
		}
	}
}

func peerVIPRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte, fail func(http.ResponseWriter, error)) {
	read := func(w http.ResponseWriter, r *http.Request) ([]byte, PeerVIPRequest, bool) {
		var req PeerVIPRequest
		if err := s.CheckPeerProtocol(r); err != nil { // R-HA-31: a coordinated apply checks the window as the sync does
			fail(w, err)
			return nil, req, false
		}
		if err := s.CheckPeerSchema(r); err != nil { // R-CFG-68: and the schema
			fail(w, err)
			return nil, req, false
		}
		if err := json.Unmarshal(body(r), &req); err != nil || len(req.VIP) == 0 {
			reply(w, http.StatusBadRequest, map[string]any{"error": `the body must be JSON {"vip": {...}}`})
			return nil, req, false
		}
		doc, err := s.peerVIPDoc(req)
		if err != nil {
			fail(w, err)
			return nil, req, false
		}
		return doc, req, true
	}
	mux.HandleFunc("POST "+PeerVIPPlanPath, func(w http.ResponseWriter, r *http.Request) { // scope peer (needScope)
		doc, _, ok := read(w, r)
		if !ok {
			return
		}
		cp, err := s.Plan(r.Context(), doc)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, cp)
	})
	mux.HandleFunc("POST "+PeerVIPApplyPath, func(w http.ResponseWriter, r *http.Request) {
		doc, req, ok := read(w, r)
		if !ok {
			return
		}
		p, rep, err := s.Apply(r.Context(), ApplyRequest{Document: string(doc), WindowMinutes: req.WindowMinutes, Save: true, NodeWritable: true})
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"pending": p, "report": rep})
	})
}
