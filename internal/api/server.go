// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
	"git.ashbyte.com/Firewallers/dmzd/internal/sysctl"
)

// MaxRequestBody is the largest request body the API reads (R-SEC-35). A bigger body is refused with 413; it is never cut and planned.
const MaxRequestBody = 4 << 20

// LimitBody refuses a request whose body is over MaxRequestBody with 413 and a message naming the limit, before any handler sees it. A body of unknown length
// is read up to the limit plus one byte.
func LimitBody(next http.Handler) http.Handler {
	tooLarge := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusRequestEntityTooLarge)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": "request body is larger than " + strconv.Itoa(MaxRequestBody) + " bytes", "limit": MaxRequestBody})
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Body == nil || r.Body == http.NoBody {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > MaxRequestBody {
			tooLarge(w)
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, MaxRequestBody+1))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if len(b) > MaxRequestBody {
			tooLarge(w)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(b))
		next.ServeHTTP(w, r)
	})
}

// Handler serves the API (docs/dev/design/overlay-api-v2.md S2). Errors are JSON `{"error": "...", "errors": [...]}` with a status that says whose fault it was.
func Handler(s *Service) http.Handler {
	h, _ := build(s)
	return h
}

// router is a ServeMux that remembers the patterns registered on it, so that a test can walk every route (S-11: a new route cannot slip past the audit).
type router struct {
	mux      *http.ServeMux
	patterns []string
}

func (r *router) HandleFunc(pattern string, f func(http.ResponseWriter, *http.Request)) {
	r.patterns = append(r.patterns, pattern)
	r.mux.HandleFunc(pattern, f)
}

// Routes lists every route pattern of the API ("METHOD /path").
func Routes(s *Service) []string {
	_, r := build(s)
	return r
}

func build(s *Service) (http.Handler, []string) {
	mux := &router{mux: http.NewServeMux()}
	reply := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	fail := func(w http.ResponseWriter, err error) {
		var ie *InvalidError
		var stale *apply.StalePlanError
		var pend *apply.PendingError
		var busy *apply.BusyError
		var blocked *apply.BlockedError
		var off *SyncOffError
		var sb *SyncBlockedError
		var sc *ScopeError
		var nw *NodeWriteError
		var pv *PeerVIPError
		var skew *pairing.SkewError
		var sskew *SchemaSkewError
		switch {
		case errors.As(err, &skew):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "pair_skew": true, "pair_protocol": s.pairProtocol()})
		case errors.As(err, &sskew):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "schema_skew": true, "schema_version": sskew.Local})
		case errors.As(err, &sc):
			reply(w, http.StatusForbidden, map[string]any{"error": err.Error(), "scope": sc.Scope, "needs": "admin", "keys": sc.Keys})
		case errors.As(err, &nw):
			reply(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		case errors.As(err, &pv):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "peer_vip": true})
		case errors.As(err, &ie):
			reply(w, http.StatusUnprocessableEntity, map[string]any{"error": err.Error(), "errors": ie.Errors})
		case errors.As(err, &off):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "sync_off": true})
		case errors.As(err, &sb): // R-HA-57
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "sync_blocked": sb.Cats})
		case errors.As(err, &stale), errors.As(err, &pend), errors.As(err, &busy), errors.As(err, &blocked):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error()})
		default:
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		}
	}
	body := func(r *http.Request) []byte { b, _ := io.ReadAll(io.LimitReader(r.Body, 4<<20)); return b }

	mux.HandleFunc("GET /v1/version", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, map[string]string{"version": s.Version})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, r *http.Request) {
		b, err := config.ReadFile(s.configPath())
		if err != nil {
			reply(w, http.StatusNotFound, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Content-Type", "application/yaml")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("POST /v1/validate", func(w http.ResponseWriter, r *http.Request) {
		errs := s.Validate(body(r))
		reply(w, 200, map[string]any{"valid": len(errs) == 0, "errors": errs})
	})
	mux.HandleFunc("POST /v1/plan", func(w http.ResponseWriter, r *http.Request) {
		cp, err := s.Plan(r.Context(), body(r))
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, cp)
	})
	mux.HandleFunc("GET "+HomePath, func(w http.ResponseWriter, r *http.Request) { // R-API-26
		v, err := s.Home()
		if err != nil {
			fail(w, err)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, v)
	})
	mux.HandleFunc("POST "+HomePlanPath, func(w http.ResponseWriter, r *http.Request) { // R-API-26
		var req HomePlanRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		doc, cp, err := s.HomePlan(r.Context(), req)
		var hc *HomeConflictError
		var hr *HomeRequestError
		switch {
		case errors.As(err, &hc):
			reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "stale": true})
		case errors.As(err, &hr):
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		case err != nil:
			fail(w, err)
		default:
			// Q-WEB-16: the apply of a document that changes node.yml must say so (node_writable), and only the keys checked above can be among them
			nk, _ := NodeChanges(docOnDisk(s.configPath()), []byte(doc))
			out := map[string]any{"document": doc, "plan": cp, "node_writable": len(nk) > 0, "node_keys": nk}
			if s.changesVIP([]byte(doc)) { // R-API-30: the peer plans the same VIPs, or the change is refused here
				pcp, err := s.peerVIPPlan(r.Context(), []byte(doc))
				if err != nil {
					fail(w, err)
					return
				}
				out["peer_plan"], out["peer_vip"] = pcp, true
			}
			reply(w, 200, out)
		}
	})
	mux.HandleFunc("POST /v1/apply", func(w http.ResponseWriter, r *http.Request) {
		var req ApplyRequest
		if b := body(r); len(b) > 0 {
			if err := json.Unmarshal(b, &req); err != nil {
				reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
				return
			}
		}
		p, rep, err := s.Apply(r.Context(), req)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"pending": p, "report": rep})
	})
	mux.HandleFunc("POST /v1/confirm", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID string `json:"id"`
		}
		_ = json.Unmarshal(body(r), &req)
		if err := s.Confirm(r.Context(), req.ID); err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"confirmed": true})
	})
	mux.HandleFunc("POST /v1/rollback", func(w http.ResponseWriter, r *http.Request) {
		if err := s.Rollback(r.Context(), "rolled back through the API"); err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"rolled_back": true})
	})
	mux.HandleFunc("GET /v1/status", func(w http.ResponseWriter, r *http.Request) {
		st := map[string]any{"version": s.Version, "pending": s.Mgr.Status()}
		if why := s.Mgr.Blocked(); why != "" {
			st["apply_blocked"] = why
		}
		if m, err := s.currentModel(); err == nil { // Q-CFG-4: the dangerous sysctl keys in effect
			if d := sysctl.ActiveDangerous(m.Sysctl, m.SysctlAlerts); len(d) > 0 {
				st["sysctl_dangerous"] = d
			}
			if hs := s.HAStatus(m); hs != nil { // R-API-17: the node's VRRP state and its sync switch and results
				st["ha"] = hs
			}
		}
		if s.Emergency != nil { // R-API-13: shown while open (never the token)
			if es := s.Emergency.Status(); es.Open {
				st["emergency"] = es
			}
		}
		reply(w, 200, st)
	})
	// R-CLI-58, R-API-13: the emergency listener, root on the unix socket only (a network listener refuses these routes before the token check)
	emRoot := func(w http.ResponseWriter, r *http.Request) bool {
		if s.Emergency == nil {
			reply(w, http.StatusNotImplemented, map[string]any{"error": "the emergency listener is not linked into this daemon"})
			return false
		}
		if ScopeOf(r.Context()) != "admin" { // a key of lower scope through the SSH proxy is not root
			reply(w, http.StatusForbidden, map[string]any{"error": "the emergency listener is root on the console only", "needs": "admin"})
			return false
		}
		return true
	}
	mux.HandleFunc("POST /v1/emergency", func(w http.ResponseWriter, r *http.Request) {
		if !emRoot(w, r) {
			return
		}
		var req emergency.Request
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		st, tok, err := s.Emergency.Start(r.Context(), req)
		if err != nil {
			code := http.StatusInternalServerError
			var ref *emergency.Refusal
			if errors.As(err, &ref) { // the daemon validates the request again (Q-CLI-17)
				code = http.StatusUnprocessableEntity
			} else if strings.Contains(err.Error(), "already open") {
				code = http.StatusConflict
			}
			reply(w, code, map[string]any{"error": err.Error(), "status": st})
			return
		}
		reply(w, 200, map[string]any{"status": st, "token": tok})
	})
	mux.HandleFunc("GET /v1/emergency", func(w http.ResponseWriter, r *http.Request) {
		if emRoot(w, r) {
			reply(w, 200, s.Emergency.Status())
		}
	})
	mux.HandleFunc("DELETE /v1/emergency", func(w http.ResponseWriter, r *http.Request) {
		if !emRoot(w, r) {
			return
		}
		if err := s.Emergency.Stop(r.Context()); err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"closed": true})
	})
	// R-API-9: the readiness check; one bounded answer with its reasons, the caller polls
	mux.HandleFunc("GET /v1/status/converged", func(w http.ResponseWriter, r *http.Request) {
		reply(w, 200, s.Converged(r.Context()))
	})
	mux.HandleFunc("GET /v1/sync/shared", func(w http.ResponseWriter, r *http.Request) {
		sh, err := s.SharedNow()
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, sh)
	})
	mux.HandleFunc("GET /v1/sync/status", func(w http.ResponseWriter, r *http.Request) {
		st, err := s.SyncStatus(r.Context())
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, st)
	})
	// `dmzctl doctor` over the API (read scope); the report is built by internal/ctl/doctor, which sets DoctorReport
	mux.HandleFunc("GET /v1/doctor", func(w http.ResponseWriter, r *http.Request) {
		if DoctorReport == nil {
			reply(w, http.StatusNotImplemented, map[string]any{"error": "doctor is not linked into this build"})
			return
		}
		reply(w, 200, DoctorReport(s.Root, s.configPath()))
	})
	// `dmzctl test` over the API (read scope, R-CLI-47): the checks only read state and send nothing to a third party (R-CLI-44); ?check=<id> (repeatable) selects some
	mux.HandleFunc("GET /v1/test", func(w http.ResponseWriter, r *http.Request) {
		if SelfTestReport == nil {
			reply(w, http.StatusNotImplemented, map[string]any{"error": "the self-test is not linked into this build"})
			return
		}
		out, err := SelfTestReport(s.Root, s.configPath(), r.URL.Query()["check"])
		if err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		reply(w, 200, out)
	})
	// the pair facts (salted machine-id hash, HA interface name) for the peer's doctor (R-SW-40, Q-HA-9)
	mux.HandleFunc("GET /v1/ha/pair-facts", func(w http.ResponseWriter, r *http.Request) {
		f, err := LocalPairFacts(s.Root, s.configPath())
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, PairFactsJSON{MachineIDHash: f.MachineIDHash, HAInterfaceName: f.HAInterfaceName, PairProtocol: s.pairProtocol(), DmzdVersion: s.Version, Time: float64(time.Now().UnixNano()) / 1e9,
			Conntrack: s.localConntrack()}) // R-HA-36
	})
	// the neighbours this node hears by LLDP, for the peer's doctor to compare the two nodes' cabling (R-LINK-16)
	mux.HandleFunc("GET /v1/lldp", func(w http.ResponseWriter, r *http.Request) {
		a, err := s.LocalLLDP(r.Context())
		if err != nil {
			reply(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		reply(w, 200, a)
	})
	// the SHA-256 of each tunnel's public key (public keys only; Q-HA-8): the HA peer compares them, `dmzctl doctor` raises AL-HA-11 on a difference
	mux.HandleFunc("GET /v1/keys/public", func(w http.ResponseWriter, r *http.Request) {
		d, err := PublicKeyDigests(s.Root, s.configPath())
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"tunnels": d})
	})
	mux.HandleFunc("POST /v1/sync/plan", func(w http.ResponseWriter, r *http.Request) {
		if err := s.CheckPeerProtocol(r); err != nil { // R-HA-31
			fail(w, err)
			return
		}
		if err := s.CheckPeerSchema(r); err != nil { // R-CFG-68
			fail(w, err)
			return
		}
		var req SyncRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		cp, err := s.SyncPlan(r.Context(), req)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, cp)
	})
	mux.HandleFunc("POST /v1/sync/apply", func(w http.ResponseWriter, r *http.Request) {
		if err := s.CheckPeerProtocol(r); err != nil { // R-HA-31
			fail(w, err)
			return
		}
		if err := s.CheckPeerSchema(r); err != nil { // R-CFG-68
			fail(w, err)
			return
		}
		var req SyncRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request body: " + err.Error()})
			return
		}
		p, rep, err := s.SyncApply(r.Context(), req)
		if err != nil {
			fail(w, err)
			return
		}
		reply(w, 200, map[string]any{"pending": p, "report": rep})
	})
	mux.HandleFunc("POST /v1/sync/push", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			WindowMinutes int `json:"window_minutes"`
		}
		_ = json.Unmarshal(body(r), &req)
		res, err := s.Push(r.Context(), req.WindowMinutes)
		if err != nil {
			var off *SyncOffError
			code, msg := http.StatusBadGateway, err.Error()
			if errors.As(err, &off) || isBlocked(err) { // R-HA-57: a block is the state, not a failure
				code = http.StatusConflict
			} else {
				_, msg = ExplainSync("push", err) // the clear message: what was expected, what happened, what to do
			}
			reply(w, code, map[string]any{"error": msg, "result": res})
			return
		}
		reply(w, 200, res)
	})
	// Q-DNS-6: lease events from an external DHCP server's hook (scope events) or from the HA peer; and, from this node's names daemon, the events to send to the peer.
	mux.HandleFunc("POST /v1/dns/events", func(w http.ResponseWriter, r *http.Request) {
		var req DNSEventsRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request: " + err.Error()})
			return
		}
		if err := s.DNSEvents(req.Events); err != nil {
			code := http.StatusBadGateway
			if checkDNSEvents(req.Events) != nil {
				code = http.StatusBadRequest
			}
			reply(w, code, map[string]any{"error": err.Error()})
			return
		}
		reply(w, 200, map[string]any{"accepted": len(req.Events)})
	})
	mux.HandleFunc("POST /v1/dns/forward", func(w http.ResponseWriter, r *http.Request) {
		var req DNSEventsRequest
		if err := json.Unmarshal(body(r), &req); err != nil {
			reply(w, http.StatusBadRequest, map[string]any{"error": "bad request: " + err.Error()})
			return
		}
		if err := s.ForwardDNSEvents(r.Context(), req.Events); err != nil {
			code := http.StatusBadGateway
			if checkDNSEvents(req.Events) != nil {
				code = http.StatusBadRequest
			}
			reply(w, code, map[string]any{"error": err.Error()})
			return
		}
		reply(w, 200, map[string]any{"forwarded": len(req.Events)})
	})
	// Q-HA-8: the backup pulls the primary's tunnel keys; the primary asks it to pull after a confirmed change.
	mux.HandleFunc("GET /v1/keys/tunnels", func(w http.ResponseWriter, r *http.Request) {
		out, err := s.TunnelKeysOut()
		if blk := s.localBlock(); blk.Blocks("keys") { // R-HA-57: a node that blocks its keys does not serve them
			err = &SyncBlockedError{Cats: []string{"keys"}, Reason: blk.Reason}
		}
		if err != nil {
			reply(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, out)
	})
	mux.HandleFunc("GET /v1/keys/tokens", func(w http.ResponseWriter, r *http.Request) { // R-API-23
		out, err := s.TokensOut()
		if blk := s.localBlock(); blk.Blocks("tokens") { // R-HA-57
			err = &SyncBlockedError{Cats: []string{"tokens"}, Reason: blk.Reason}
		}
		if err != nil {
			reply(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		reply(w, 200, out)
	})
	mux.HandleFunc("POST /v1/keys/notify", func(w http.ResponseWriter, r *http.Request) { // R-API-23: `dmzd token create|revoke` on the primary asks the backup to pull
		go s.NotifyPeerKeys(context.Background())
		reply(w, http.StatusAccepted, map[string]any{"notified": true})
	})
	mux.HandleFunc("POST /v1/keys/sync", func(w http.ResponseWriter, r *http.Request) {
		res, err := s.PullTunnelKeys(r.Context())
		switch {
		case err != nil && res == nil:
			var off *SyncOffError
			if errors.As(err, &off) || isBlocked(err) {
				reply(w, http.StatusConflict, map[string]any{"error": err.Error(), "sync_off": true})
				return
			}
			reply(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		case err != nil:
			reply(w, http.StatusInternalServerError, map[string]any{"error": err.Error(), "result": res})
		case len(res.Conflicts) > 0:
			reply(w, http.StatusConflict, map[string]any{"error": "this node holds a different key for: " + strings.Join(res.Conflicts, ", ") + "; nothing was overwritten", "result": res})
		default:
			reply(w, 200, res)
		}
	})
	ui := http.StripPrefix("/ui/", http.FileServerFS(UI()))
	mux.HandleFunc("GET /ui/", func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		ui.ServeHTTP(w, r)
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/ui/", http.StatusFound) })
	captureRoute(mux, s, reply, body) // R-AI-13
	secretRoutes(mux, s, reply)       // Q-SEC-4
	observeRoutes(mux, s, reply, body)
	nodeRoutes(mux, s)                          // R-API-15
	overviewRoutes(mux, s, reply)               // R-API-27
	systemRoutes(mux, s, reply, fail)           // R-API-28
	interfaceRoutes(mux, s, reply)              // R-API-29
	uplinkRoutes(mux, s, reply)                 // R-MWAN-8
	peerVIPRoutes(mux, s, reply, body, fail)    // R-API-30
	migrationRoutes(mux, s, reply, fail)        // R-MIG-28
	vpnRoutes(mux, s, reply, body, fail)        // R-API-31
	fwRoutes(mux, s, reply, body, fail)         // R-FW-60
	vpnSiteRoutes(mux, s, reply, body, fail)    // R-API-32, R-API-33
	vpnStatusRoutes(mux, s, reply)              // R-API-38
	configFileRoutes(mux, s, reply, body, fail) // R-API-34
	mux.HandleFunc("GET /v1/openapi.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(OpenAPI)
	})
	return LimitBody(mux.mux), mux.patterns
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
