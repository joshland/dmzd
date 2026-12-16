// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"rsc.io/qr"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// VPNClientPath adds a phone or a laptop to a WireGuard remote-access tunnel from the page (R-API-31, Q-WEB-14 point 3, Q-WEB-16): the box makes the
// client's key pair, picks its address (R-ENR-8), puts the peer into the document, plans it, and returns the client's wg-quick file and its QR code. The
// private key is in this answer only: it is never written on the box, kept by the daemon, or put in the document. The page applies the document as any
// other change; the file works once the change is kept.
const VPNClientPath = "/v1/vpn/client"

// VPNClientRequest is the body of POST /v1/vpn/client.
type VPNClientRequest struct {
	Base   string `json:"base"`   // the SHA-256 of the document the page read (GET /v1/home)
	Tunnel string `json:"tunnel"` // the tunnel; "" when the document has one
	Name   string `json:"name"`   // the new peer's name
}

// QRView is a QR code as rows of modules, "1" dark: the page draws it with DOM calls (R-API-7), never from markup or a data URL.
type QRView struct {
	Size int      `json:"size"`
	Rows []string `json:"rows"`
}

// VPNClientView is the answer of POST /v1/vpn/client.
type VPNClientView struct {
	Document string            `json:"document"`
	Plan     *apply.ChangePlan `json:"plan"`
	Tunnel   string            `json:"tunnel"`
	Name     string            `json:"name"`
	Address  string            `json:"address"`
	Conf     string            `json:"conf"` // the client's wg-quick file, with its private key
	QR       QRView            `json:"qr"`
}

// VPNRequestError is a request the box cannot turn into a client (no such tunnel, a name in use, no endpoint).
type VPNRequestError struct{ Msg string }

func (e *VPNRequestError) Error() string { return e.Msg }

func (s *Service) readBoxFile(p string) ([]byte, error) {
	if s.ReadBoxFile != nil {
		return s.ReadBoxFile(p)
	}
	return os.ReadFile(paths.RP(s.Root, p))
}

// qrOf encodes text at level M (the wg-quick file of a phone fits well within version 40).
func qrOf(text string) (QRView, error) {
	c, err := qr.Encode(text, qr.M)
	if err != nil {
		return QRView{}, err
	}
	v := QRView{Size: c.Size}
	for y := 0; y < c.Size; y++ {
		var b strings.Builder
		for x := 0; x < c.Size; x++ {
			if c.Black(x, y) {
				b.WriteByte('1')
			} else {
				b.WriteByte('0')
			}
		}
		v.Rows = append(v.Rows, b.String())
	}
	return v, nil
}

// VPNClient is POST /v1/vpn/client.
func (s *Service) VPNClient(ctx context.Context, req VPNClientRequest) (*VPNClientView, error) {
	if err := managed.Refuse(s.Root, "a change from this page"); err != nil { // R-CLI-57
		return nil, &VPNRequestError{err.Error()}
	}
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	if req.Base != homeBase(cur) {
		return nil, &HomeConflictError{}
	}
	v, err := config.Parse(cur)
	if err != nil {
		return nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil, err
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	priv := base64.StdEncoding.EncodeToString(key.Bytes())
	pub := base64.StdEncoding.EncodeToString(key.PublicKey().Bytes())
	r, err := enrol.NewRequest(req.Name, pub, req.Tunnel, "", time.Now().Unix())
	if err != nil {
		return nil, &VPNRequestError{err.Error()}
	}
	serverKey := func(t string) (string, string, error) {
		tun := m.Tunnel(t)
		if tun == nil {
			return "", "", errors.New("no tunnel")
		}
		p := tun.KeyDir() + "/public.key"
		b, err := s.readBoxFile(p)
		return string(b), p, err
	}
	ap, err := enrol.Approve(m, r, enrol.ApproveOpts{Tunnel: req.Tunnel}, serverKey)
	if err != nil {
		return nil, &VPNRequestError{err.Error()}
	}
	t := ap.Tunnel
	steps := []string{"vpn", t.Group, "tunnels", "[" + t.Name + "]", "peers"}
	var peers []any
	if l, ok := valueAt(v, steps).([]any); ok {
		peers = l
	} else if valueAt(v, steps[:4]) == nil {
		return nil, &VPNRequestError{fmt.Sprintf("tunnel %s is not written as an entry of vpn.%s.tunnels; add the client with dmzctl", t.Name, t.Group)}
	}
	var buf bytes.Buffer
	buf.WriteByte('[')
	for _, p := range peers {
		writeJSON(&buf, p)
		buf.WriteByte(',')
	}
	nb, _ := json.Marshal(map[string]string{"name": r.Name, "ip": ap.IP.String(), "public_key": pub})
	buf.Write(nb)
	buf.WriteByte(']')
	doc, err := spliceDoc(cur, steps, buf.Bytes())
	if err != nil {
		return nil, err
	}
	if errs := s.Validate(doc); len(errs) > 0 {
		return nil, &InvalidError{errs}
	}
	if err := s.checkProtected(ScopeOf(ctx), doc); err != nil {
		return nil, err
	}
	cp, err := s.Plan(ctx, doc)
	if err != nil {
		return nil, err
	}
	v2, _ := config.Parse(doc)
	m2, err := model.Resolve(v2)
	if err != nil {
		return nil, err
	}
	t2 := m2.Tunnel(t.Name)
	var peer *model.Peer
	for _, p := range t2.Peers {
		if p.Name == r.Name {
			peer = p
		}
	}
	if peer == nil {
		return nil, errors.New("the new peer is not in the planned document")
	}
	resp, err := ap.Response(enrol.AllowedIPs(m2, t2, t2.EffectivePolicy(peer)), "")
	if err != nil {
		return nil, err
	}
	conf, err := enrol.WGQuickConfig(priv, resp)
	if err != nil {
		return nil, err
	}
	code, err := qrOf(conf)
	if err != nil {
		return nil, err
	}
	return &VPNClientView{Document: string(doc), Plan: cp, Tunnel: t.Name, Name: r.Name, Address: resp.Address, Conf: conf, QR: code}, nil
}

func vpnRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte, fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("POST "+VPNClientPath, func(w http.ResponseWriter, r *http.Request) { // R-API-31: scope plan, as a review
		var req VPNClientRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		v, err := s.VPNClient(r.Context(), req)
		var hc *HomeConflictError
		var vr *VPNRequestError
		switch {
		case errors.As(err, &hc):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "stale": true})
		case errors.As(err, &vr):
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			w.Header().Set("Cache-Control", "no-store") // the answer holds a private key
			reply(w, 200, v)
		}
	})
}
