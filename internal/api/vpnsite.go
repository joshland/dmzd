// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/managed"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

// Site-to-site tunnels from the page (R-API-32, R-API-33, Q-WEB-17). POST /v1/vpn/site puts a new WireGuard site (as `dmzctl vpn site add` does, R-VPN-29) or
// a new pre-shared-key IPsec tunnel (R-IPSEC-3) into the document on disk and plans it; GET /v1/vpn/site/{name} is what the other end must configure.
const VPNSitePath = "/v1/vpn/site"

// MinSitePSK is the shortest IPsec pre-shared key the page may store (R-API-32).
const MinSitePSK = 16

// VPNSiteRequest is the body of POST /v1/vpn/site.
type VPNSiteRequest struct {
	Base     string   `json:"base"`      // the SHA-256 of the document the page read (GET /v1/home)
	Kind     string   `json:"kind"`      // wireguard or ipsec
	Name     string   `json:"name"`      // the site's name: the peer and its tunnel (WireGuard), the tunnel (IPsec)
	Networks []string `json:"networks"`  // the site's networks
	ToSite   string   `json:"to_site"`   // allow (default) or deny: from our LANs to the site
	FromSite string   `json:"from_site"` // deny (default) or allow: from the site to our LANs
	// WireGuard
	PublicKey string `json:"public_key"`
	Endpoint  string `json:"endpoint"` // host:port; empty when the site connects to us
	// IPsec
	Peer          string   `json:"peer"`           // the site's address or DNS name
	Local         string   `json:"local"`          // node (default), vip or wan (R-IPSEC-8)
	LocalNetworks []string `json:"local_networks"` // ours; default every LAN network
	Initiate      *bool    `json:"initiate"`       // default true (R-IPSEC-26)
	PSK           string   `json:"psk"`            // stored as /etc/dmz/ipsec/<name>.psk before the plan; never answered or logged
}

// VPNSiteView is the answer of POST /v1/vpn/site.
type VPNSiteView struct {
	Document  string            `json:"document"`
	Plan      *apply.ChangePlan `json:"plan"`
	Kind      string            `json:"kind"`
	Name      string            `json:"name"`
	Address   string            `json:"address,omitempty"` // the site's tunnel address (WireGuard)
	KeyFile   string            `json:"key_file,omitempty"`
	KeyStored bool              `json:"key_stored"`
}

// VPNSiteRemote is the answer of GET /v1/vpn/site/{name}.
type VPNSiteRemote struct {
	Kind   string `json:"kind"`
	Name   string `json:"name"`
	Remote string `json:"remote"`
}

// VPNSiteForbidden is an IPsec key the caller may not store (R-SEC-43: TLS or the unix socket; Q-SEC-4: the admin scope).
type VPNSiteForbidden struct{ Msg string }

func (e *VPNSiteForbidden) Error() string { return e.Msg }

func allowDeny(v, dflt string) (string, error) {
	switch v {
	case "":
		return dflt, nil
	case "allow", "deny":
		return v, nil
	}
	return "", &VPNRequestError{fmt.Sprintf("'%s' is not allow or deny", v)}
}

func anyList(l []string) []any {
	out := make([]any, len(l))
	for i, x := range l {
		out[i] = strings.TrimSpace(x)
	}
	return out
}

// VPNSite is POST /v1/vpn/site. secretOK says whether the request may store a secret (its transport and scope).
func (s *Service) VPNSite(ctx context.Context, req VPNSiteRequest, secretOK func() error) (*VPNSiteView, error) {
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
	cfg, _ := v.(*config.Map)
	if cfg == nil {
		cfg = config.NewMap()
	}
	toSite, err := allowDeny(req.ToSite, "allow") // Q-WEB-17 point 1: our LANs out, the site in denied
	if err != nil {
		return nil, err
	}
	fromSite, err := allowDeny(req.FromSite, "deny")
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, &VPNRequestError{"give the site a name"}
	}
	for i := range req.Networks {
		req.Networks[i] = strings.TrimSpace(req.Networks[i])
	}
	if err := enrol.CheckSiteNetworks(req.Networks); err != nil {
		return nil, &VPNRequestError{strings.Replace(err.Error(), "--remote", "the site's networks", 1)}
	}
	view := &VPNSiteView{Kind: req.Kind, Name: name}
	var steps []string
	var section any
	switch req.Kind {
	case "wireguard":
		key, err := enrol.ValidateKey(strings.TrimSpace(req.PublicKey), "the site's public key")
		if err != nil {
			return nil, &VPNRequestError{err.Error()}
		}
		pol := config.NewMap()
		pol.Set("default", fromSite)
		in := config.NewMap()
		in.Set("default", toSite)
		pol.Set("inbound", in)
		if _, err := enrol.AddSite(cfg, enrol.SiteSpec{Name: name, PublicKey: key, Endpoint: strings.TrimSpace(req.Endpoint), Remote: req.Networks, Policy: pol}); err != nil {
			return nil, &VPNRequestError{err.Error()}
		}
		steps = []string{"vpn"}
		section, _ = cfg.Get("vpn")
	case "ipsec":
		peer := strings.TrimSpace(req.Peer)
		if peer == "" {
			return nil, &VPNRequestError{"give the site's address or DNS name"}
		}
		locals := req.LocalNetworks
		if len(locals) == 0 {
			m, err := model.Resolve(v)
			if err != nil {
				return nil, err
			}
			for _, n := range m.LanNetworks() {
				locals = append(locals, n.String())
			}
		}
		t := config.NewMap()
		t.Set("name", name)
		t.Set("peer", peer)
		if req.Local != "" && req.Local != "node" {
			t.Set("local", req.Local)
		}
		view.KeyFile = secretfiles.DirIPsec + "/" + name + ".psk"
		auth := config.NewMap()
		auth.Set("psk_file", view.KeyFile)
		t.Set("auth", auth)
		t.Set("local_networks", anyList(locals))
		t.Set("peer_networks", anyList(req.Networks))
		if req.Initiate != nil && !*req.Initiate {
			t.Set("initiate", false)
		}
		in := config.NewMap()
		in.Set("default", toSite)
		t.Set("inbound", in)
		out := config.NewMap()
		out.Set("default", fromSite)
		t.Set("outbound", out)
		steps = []string{"ipsec", "tunnels"}
		var list []any
		if l, ok := valueAt(v, steps).([]any); ok {
			list = l
		}
		for _, e := range list {
			if m, _ := e.(*config.Map); m != nil {
				if n, _ := m.Get("name"); n == name {
					return nil, &VPNRequestError{fmt.Sprintf("an IPsec tunnel named '%s' already exists", name)}
				}
			}
		}
		section = append(list, t)
	default:
		return nil, &VPNRequestError{"kind must be wireguard or ipsec"}
	}
	var buf bytes.Buffer
	writeJSON(&buf, section)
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
	if req.Kind == "ipsec" && req.PSK != "" { // R-API-32: the key is stored before the plan, so the first apply already gives it to charon (R-IPSEC-11)
		psk := req.PSK
		req.PSK = ""
		switch {
		case len(psk) < MinSitePSK:
			return nil, &VPNRequestError{fmt.Sprintf("the key must be at least %d characters", MinSitePSK)}
		case len(psk) > MaxSecretValue || strings.ContainsAny(psk, "\r\n\x00"):
			return nil, &VPNRequestError{"the key must be one line of at most 4096 characters"}
		case secretfiles.CheckValue(secretfiles.KeyIPsecPSK, []byte(psk)) != "": // R-SEC-59
			return nil, &VPNRequestError{secretfiles.CheckValue(secretfiles.KeyIPsecPSK, []byte(psk))}
		}
		if err := secretOK(); err != nil {
			return nil, err
		}
		if err := secretfiles.Write(secretfiles.KeyIPsecPSK, view.KeyFile, s.realSecretPath(view.KeyFile), []byte(psk), true); err != nil {
			return nil, err
		}
		view.KeyStored = true
	}
	cp, err := s.Plan(ctx, doc)
	if err != nil {
		return nil, err
	}
	view.Document, view.Plan = string(doc), cp
	if req.Kind == "wireguard" {
		v2, _ := config.Parse(doc)
		if m2, err := model.Resolve(v2); err == nil {
			if _, p := siteOf(m2, name); p != nil && p.IP != nil {
				view.Address = p.IP.String()
			}
		}
	}
	return view, nil
}

// siteOf is the WireGuard site of that name and its tunnel.
func siteOf(m *model.Model, name string) (*model.Tunnel, *model.Peer) {
	for _, t := range m.Tunnels() {
		for _, p := range t.Peers {
			if p.Site() && p.Name == name {
				return t, p
			}
		}
	}
	return nil, nil
}

// ipsecRemote is what the other end of an IPsec tunnel must configure (R-API-33): the mirror of this side's settings, never the key.
func ipsecRemote(m *model.Model, t *model.Tunnel) string {
	sp := t.IPsec
	ours := enrol.OurWanAddress(m)
	if a, ok := m.IPsecLocalAddr(t); ok {
		ours = a.String()
	}
	or := func(v, dflt string) string {
		if v == "" {
			return dflt
		}
		return v
	}
	nets := func(l []netip.Prefix) string {
		var s []string
		for _, p := range l {
			s = append(s, p.String())
		}
		return strings.Join(s, ", ")
	}
	auth := "pre-shared key: the same key as on this side"
	if sp.PSKFile == "" {
		auth = "certificates: this side's certificate is " + sp.Cert + ", signed by its CA"
	}
	start := "this side starts the connection; the remote may answer only"
	if !sp.Initiate {
		start = "the remote must start the connection; this side answers"
	}
	L := []string{
		"# --- IPsec on the remote side (IKEv2, route-based or policy-based) ---",
		"remote gateway:   " + ours,
		"authentication:   " + auth,
		"local identity:   " + or(sp.RemoteID, "its own address ("+sp.Peer+")"),
		"remote identity:  " + or(sp.LocalID, ours),
		"IKE proposal:     " + strings.Join(sp.IKE, ", "),
		"ESP proposal:     " + strings.Join(sp.ESP, ", "),
		"local networks:   " + nets(sp.PeerNets),
		"remote networks:  " + nets(sp.LocalNets),
		"who starts:       " + start,
	}
	return strings.Join(L, "\n")
}

// VPNSiteRemoteOf is GET /v1/vpn/site/{name} on the saved configuration.
func (s *Service) VPNSiteRemoteOf(name string) (*VPNSiteRemote, error) {
	cur, err := config.ReadFile(s.configPath())
	if err != nil {
		return nil, err
	}
	v, err := config.Parse(cur)
	if err != nil {
		return nil, &InvalidError{[]string{"invalid YAML: " + err.Error()}}
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil, err
	}
	if t, p := siteOf(m, name); p != nil {
		pub := "<shown once the change is applied: the box makes the tunnel's key then>"
		if b, err := s.readBoxFile(t.KeyDir() + "/public.key"); err == nil {
			pub = strings.TrimSpace(string(b))
		}
		return &VPNSiteRemote{Kind: "wireguard", Name: name, Remote: enrol.SiteRemote(m, t, p, pub)}, nil
	}
	if t := m.IPsecTunnel(name); t != nil {
		return &VPNSiteRemote{Kind: "ipsec", Name: name, Remote: ipsecRemote(m, t)}, nil
	}
	return nil, errNoSite
}

var errNoSite = errors.New("no site of that name in the saved configuration")

func vpnSiteRoutes(mux *router, s *Service, reply func(http.ResponseWriter, int, any), body func(*http.Request) []byte, fail func(http.ResponseWriter, error)) {
	mux.HandleFunc("POST "+VPNSitePath, func(w http.ResponseWriter, r *http.Request) { // R-API-32: scope plan, as a review; a key needs what a secret write needs
		var req VPNSiteRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body"}) // the parser's message may quote the key
			return
		}
		secretOK := func() error {
			if !secretTransportOK(r) {
				return &VPNSiteForbidden{"a key is accepted only over TLS or the root-only unix socket"}
			}
			if need := secretWriteScope(r.Context()); !allows(ScopeOf(r.Context()), need) {
				return &VPNSiteForbidden{"storing the key needs the " + need + " scope: an administrator adds an IPsec site"}
			}
			return nil
		}
		v, err := s.VPNSite(r.Context(), req, secretOK)
		req.PSK = ""
		var hc *HomeConflictError
		var vr *VPNRequestError
		var fb *VPNSiteForbidden
		switch {
		case errors.As(err, &hc):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "stale": true})
		case errors.As(err, &vr):
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case errors.As(err, &fb):
			reply(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			reply(w, 200, v)
		}
	})
	mux.HandleFunc("GET "+VPNSitePath+"/{name}", func(w http.ResponseWriter, r *http.Request) { // R-API-33: scope read; no secret in it
		v, err := s.VPNSiteRemoteOf(r.PathValue("name"))
		switch {
		case errors.Is(err, errNoSite):
			reply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			reply(w, 200, v)
		}
	})
}
