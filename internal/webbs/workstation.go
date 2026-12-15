// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"fmt"
	"html/template"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"git.ashbyte.com/Firewallers/dmzd/internal/probe"
)

// SocketPath is the default unix socket of workstation mode (R-WEB-56): $XDG_RUNTIME_DIR/dmzd-webbs.sock, else ~/.dmzd/webbs.sock.
func SocketPath(getenv func(string) string, home string) string {
	if d := getenv("XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "dmzd-webbs.sock")
	}
	return filepath.Join(home, ".dmzd", "webbs.sock")
}

// DefaultKnownHosts is the webbs-private known_hosts (R-WEB-58).
func DefaultKnownHosts(home string) string { return filepath.Join(home, ".dmzd", "known_hosts") }

// ListenUnix opens the socket: its folder is made 0700 when it has to be created, the socket is 0600 (R-WEB-56). A stale socket is replaced;
// anything else at the path is an error.
func ListenUnix(path string) (net.Listener, error) {
	dir := filepath.Dir(path)
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return nil, err
		}
	}
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if c, err := net.Dial("unix", path); err == nil {
			_ = c.Close()
			return nil, fmt.Errorf("%s: another dmzd-webbs is listening there", path)
		}
		_ = os.Remove(path)
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

// serveSocket serves the same routes on the unix socket (R-WEB-56); the login code and session rules apply (R-WEB-2). It returns the closer.
func (s *Server) serveSocket() (func(), error) {
	ln, err := ListenUnix(s.opt.Socket)
	if err != nil {
		return nil, err
	}
	hs := &http.Server{Handler: s.routes(), ReadHeaderTimeout: 10e9, MaxHeaderBytes: 16 << 10, ConnContext: markSocket} // R-WEB-74
	go func() { _ = hs.Serve(ln) }()
	return func() {
		sd, cancel := context.WithTimeout(context.Background(), 2e9)
		defer cancel()
		_ = hs.Shutdown(sd)
		_ = os.Remove(s.opt.Socket)
	}, nil
}

// wsState is what a Connect to a node has found (R-WEB-58).
type wsState struct {
	mu      sync.Mutex
	pending *pendingKey
	result  *probe.Result
	conn    Conn
}

type pendingKey struct {
	Conn  Conn
	Key   HostKey
	State KeyState
}

func (s *Server) sshProbe() *SSHProbe {
	r := s.opt.Runner
	if r == nil {
		r = ExecRunner{}
	}
	kh := s.opt.KnownHosts
	if kh == "" {
		if home, err := SystemHome(); err == nil {
			kh = DefaultKnownHosts(home)
		}
	}
	return &SSHProbe{Runner: r, KnownHosts: kh}
}

// probedNICs are the connected node's NICs as the listing source of step 1 (R-WEB-12), when a node was read.
func (s *Server) probedNICs() ([]NIC, bool) {
	s.ws.mu.Lock()
	defer s.ws.mu.Unlock()
	if s.ws.result == nil {
		return nil, false
	}
	out := make([]NIC, 0, len(s.ws.result.NICs))
	for _, n := range s.ws.result.NICs {
		st := "down"
		if n.Link {
			st = "up"
		}
		out = append(out, NIC{Name: n.Name, MAC: strings.ToLower(n.MAC), Carrier: n.Link, State: st})
	}
	return out, true
}

const connectTmpl = `{{define "connect"}}<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Connect to a node</title><link rel="stylesheet" href="/style.css"></head><body><main>
<h1>Connect to a node</h1>
<p><a href="/">Back to step 1</a></p>
{{if .Err}}<p class="err" role="alert">{{.Err}}</p>{{end}}
{{if .Pending}}<section><h2>Confirm the host key</h2>
<p>{{.Pending.Conn.Host}} port {{.Pending.Conn.Port}} offers this {{.Pending.Key.Type}} key:</p>
<p><code>{{.Pending.Key.Fingerprint}}</code></p>
{{if .Changed}}<p class="err">This is NOT the key confirmed before. Continue only if you expected the node to change its key (a reinstall).</p>{{end}}
<form method="post" action="/connect/confirm">{{if .Changed}}<label><input type="checkbox" name="replace" value="yes"> I expect the key to have changed</label> {{end}}<button type="submit">The fingerprint is right: trust it and read the node</button></form>
<p class="mut">Compare it with the fingerprint on the node's console. Nothing is trusted until you confirm.</p></section>
{{else if .Result}}<section><h2>{{.Conn.Host}}</h2>
<p>dmzd {{.Result.Dmzd}}, kernel {{.Result.Kernel}}, {{.Result.CPU.Count}} CPU ({{.Result.CPU.Model}}), {{.Result.MemMB}} MB.</p>
<table><tr><th>NIC</th><th>MAC</th><th>Link</th><th>Driver</th><th>IPv4</th></tr>{{range .Result.NICs}}<tr><td>{{.Name}}</td><td>{{.MAC}}</td><td>{{if .Link}}up{{else}}down{{end}}</td><td>{{.Driver}}</td><td>{{range .IPv4}}{{.}} {{end}}</td></tr>{{end}}</table>
<p class="mut">Step 1 now lists these NICs. {{.PingNote}}</p></section>
{{else}}<form method="post" action="/connect">
<p><label>Host <input name="host" value="{{.Host}}" required></label> <label>Port <input name="port" value="22" size="5"></label></p>
<p><label><input type="radio" name="auth" value="agent" checked> use the ssh agent</label> <label><input type="radio" name="auth" value="key"> key file <input name="key" placeholder="~/.ssh/id_ed25519"></label></p>
<button type="submit">Connect</button></form>
<p class="mut">The node needs its probe login: on its console, <code>dmzctl probe enable --key FILE</code>.</p>{{end}}
</main></body></html>{{end}}`

func init() { template.Must(pages.Parse(connectTmpl)) }

func (s *Server) workstationRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /connect", s.guard(s.getConnect))
	mux.HandleFunc("POST /connect", s.guard(s.postConnect))
	mux.HandleFunc("POST /connect/confirm", s.guard(s.postConnectConfirm))
}

func (s *Server) connectOffered(w http.ResponseWriter) bool {
	if !s.TargetCan().CanProbe {
		s.refuse(w, http.StatusNotFound, "This session cannot connect to a node.", "Connecting is offered in workstation mode: start dmzd-webbs --workstation on the admin workstation.", "/", "Back to the start")
		return false
	}
	return true
}

func (s *Server) renderConnect(w http.ResponseWriter, data map[string]any) {
	s.ws.mu.Lock()
	if s.ws.pending != nil {
		data["Pending"], data["Changed"] = s.ws.pending, s.ws.pending.State == KeyChanged
	}
	if s.ws.result != nil && s.ws.pending == nil {
		data["Result"], data["Conn"] = s.ws.result, s.ws.conn
		_, err := DevicePinger{}.Ping(netip.MustParseAddr("192.0.2.1"))
		data["PingNote"] = strings.Replace(err.Error(), "192.0.2.1", "an address", 1)
	}
	s.ws.mu.Unlock()
	s.render(w, "connect", data)
}

func (s *Server) getConnect(w http.ResponseWriter, r *http.Request) {
	if s.connectOffered(w) {
		s.renderConnect(w, map[string]any{})
	}
}

func (s *Server) postConnect(w http.ResponseWriter, r *http.Request) {
	if !s.connectOffered(w) || !s.readForm(w, r, "/connect", "Back to Connect") {
		return
	}
	port, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get("port")))
	if err != nil {
		port = 22
	}
	c := Conn{Host: strings.TrimSpace(r.PostForm.Get("host")), Port: port}
	if r.PostForm.Get("auth") == "key" {
		c.Key = strings.TrimSpace(r.PostForm.Get("key"))
		if strings.HasPrefix(c.Key, "~/") {
			if h, err := os.UserHomeDir(); err == nil {
				c.Key = filepath.Join(h, c.Key[2:])
			}
		}
	}
	p := s.sshProbe()
	hk, err := p.Scan(r.Context(), c)
	if err != nil {
		s.renderConnect(w, map[string]any{"Err": err.Error(), "Host": c.Host})
		return
	}
	s.ws.mu.Lock()
	s.ws.pending, s.ws.conn = &pendingKey{Conn: c, Key: hk, State: p.State(c, hk)}, c
	known := s.ws.pending.State == KeyKnown
	s.ws.mu.Unlock()
	if known { // a key the admin confirmed before: read the node at once
		s.finishConnect(w, r, p, false)
		return
	}
	s.renderConnect(w, map[string]any{})
}

func (s *Server) postConnectConfirm(w http.ResponseWriter, r *http.Request) {
	if !s.connectOffered(w) || !s.readForm(w, r, "/connect", "Back to Connect") {
		return
	}
	s.finishConnect(w, r, s.sshProbe(), r.PostForm.Get("replace") == "yes")
}

// finishConnect writes the confirmed key (a changed one only with the explicit second confirmation) and reads the node.
func (s *Server) finishConnect(w http.ResponseWriter, r *http.Request, p *SSHProbe, replace bool) {
	s.ws.mu.Lock()
	pend := s.ws.pending
	s.ws.mu.Unlock()
	if pend == nil {
		s.renderConnect(w, map[string]any{"Err": "Nothing to confirm: connect first."})
		return
	}
	if err := p.Confirm(pend.Conn, pend.Key, replace); err != nil {
		s.renderConnect(w, map[string]any{"Err": err.Error()})
		return
	}
	res, err := p.Probe(r.Context(), pend.Conn)
	s.ws.mu.Lock()
	s.ws.pending = nil
	if err == nil {
		s.ws.result = &res
	}
	s.ws.mu.Unlock()
	if err != nil {
		s.renderConnect(w, map[string]any{"Err": err.Error(), "Host": pend.Conn.Host})
		return
	}
	s.renderConnect(w, map[string]any{})
}
