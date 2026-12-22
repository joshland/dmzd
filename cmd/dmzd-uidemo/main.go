// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-uidemo serves the web UI over the real API handler on a pretend box, for working on the page (Q-WEB-14, docs/dev/design/web-home.md).
// A development tool: not packaged (packaging/arch/PKGBUILD names the programs it ships), needs no root, and changes nothing on the host. The box is
// one of examples/ (its node.yml and dmzd.yml, merged); every command the API would run goes to a fake runner and every file it writes to memory, so
// validate, plan, apply, confirm and roll back behave as on a box and leave no trace. The page is read from disk at each request, so an edit to
// internal/api/ui shows on a reload. The overview's traffic, CPU, memory and storage (R-API-27) are made up: an hour of them at the start, then a sample
// every 10 seconds.
//
// What an apply did is read back under /demo/: GET /demo/files (every file in the pretend box, with its size), GET /demo/file?path=P (one file's
// content), GET /demo/commands?since=N (the commands the box would have run, from the Nth on), GET /demo/audit (the API's audit log: logins, applies).
// The page logs in as a network listener's page does (R-API-25): the demo makes one web user, --user and --password. MemFS has no lock, so every request runs alone.
//
//	dmzd-uidemo [--listen 127.0.0.1:8480] [--example home] [--ui internal/api/ui]
package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
	"git.ashbyte.com/Firewallers/dmzd/internal/vici"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
	"gopkg.in/yaml.v3"
)

func main() {
	banner.Main("dmzd-uidemo")
	listen := flag.String("listen", "127.0.0.1:8480", "address to serve the demo on (plain HTTP; a pretend box, so anyone who can reach it only sees the example)")
	example := flag.String("example", "home", "folder under --examples holding node.yml (or node-a.yml) and dmzd.yml")
	examples := flag.String("examples", "examples", "the examples folder")
	uiDir := flag.String("ui", "internal/api/ui", "the page's files, read at each request")
	user := flag.String("user", "demo", "the demo's web user")
	role := flag.String("role", "admin", "its role: admin, apply or read (R-SEC-52)")
	password := flag.String("password", "demo-password", "its password (at least 10 characters)")
	zone := flag.String("zone", distro.LocalZone(func(p string) string { return p }), "the zone the pretend box's /etc/localtime names, the TZ without time.tz (Q-TIME-2); default this machine's, \"\" for none")
	fresh := flag.Bool("fresh", false, "start from an empty box; by default the example is applied and confirmed first, so a run shows only its own changes")
	flag.Parse()
	if why := refuseOnABox(os.Geteuid(), "/"); why != "" { // R-SEC-55: a development tool with a known password never runs on a firewall
		fmt.Fprintln(os.Stderr, "dmzd-uidemo: "+why)
		os.Exit(1)
	}

	doc, node, shared, err := loadExample(filepath.Join(*examples, *example))
	if err != nil {
		log.Fatalf("dmzd-uidemo: %v", err)
	}
	state, err := os.MkdirTemp("", "dmzd-uidemo-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(state)
	if *zone != "" { // the pretend box's clock zone (R-TIME-17, Q-TIME-2)
		if err := os.MkdirAll(filepath.Join(state, "etc"), 0o755); err != nil {
			log.Fatal(err)
		}
		if err := os.Symlink("/usr/share/zoneinfo/"+*zone, filepath.Join(state, "etc", "localtime")); err != nil {
			log.Fatal(err)
		}
	}
	// the two files of a box (R-CFG-58), as the example has them: the page's Advanced tab shows dmzd.yml and node.yml (R-API-34)
	cfg := filepath.Join(state, config.MainFile)
	if err := os.WriteFile(filepath.Join(state, config.NodeFile), node, 0o600); err != nil {
		log.Fatal(err)
	}
	if err := os.WriteFile(cfg, shared, 0o600); err != nil {
		log.Fatal(err)
	}

	mgr, mem, run := newManager(nicsOf(doc))
	svc := &api.Service{
		Mgr:           mgr,
		ConfigPath:    cfg,
		Root:          state,
		Version:       "demo",
		TokensPath:    filepath.Join(state, "api-tokens.json"),
		NamesSocket:   filepath.Join(state, "names.sock"),                                                             // nothing listens: no lease names
		NodeExporter:  "http://127.0.0.1:1/",                                                                          // nothing listens: no node metrics
		CaptureRunner: &apply.FakeRunner{},                                                                            // never tcpdump on this host
		StatusRunner:  &demoVPN{next: demoStatus(doc), cfg: filepath.Join(state, config.MainFile), start: time.Now()}, // chrony, ip addr and wg on the pretend box (R-API-28, R-API-29, R-API-38)
		ListSAs:       func() ([]vici.SA, error) { return nil, nil },                                                  // charon has no SA: every IPsec site is down (R-API-38)
		ReadBoxFile:   mem.ReadFile,                                                                                   // the tunnel keys the pretend box made (R-API-31)
	}
	if !*fresh {
		// the seed is root on the pretend box, as dmzctl on the socket; the browser is not (below)
		if err := seed(api.TrustScopeHeader(api.Handler(svc)), doc); err != nil {
			log.Fatalf("dmzd-uidemo: applying the example: %v", err)
		}
		run.Log = nil // nothing else runs yet: the log starts at the seeded box
	}
	h := http.NewServeMux()
	h.Handle("/ui/", noStore(http.StripPrefix("/ui/", http.FileServer(http.Dir(*uiDir)))))
	// the browser gets what a network listener serves (R-API-25): a web session or a bearer token, the audit log, no root-only route
	web := webauth.New(filepath.Join(state, "web-users.json"))
	if err := web.Users.Add(*user, *role, *password, time.Now()); err != nil {
		log.Fatalf("dmzd-uidemo: the demo user: %v", err)
	}
	audit := &api.Audit{Path: filepath.Join(state, "audit.log")}
	h.Handle("/", demoTLS(api.NetworkHandler(&api.Tokens{Path: svc.TokensPath}, web, audit, api.Handler(svc))))
	h.HandleFunc("GET /demo/audit", func(w http.ResponseWriter, _ *http.Request) {
		b, _ := os.ReadFile(audit.Path)
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write(b)
	})
	inspect(h, mem, run)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dmzd-uidemo: example %s, page from %s\n  open http://%s/ui/ and log in as %s (password %s, role %s)\n", *example, *uiDir, ln.Addr(), *user, *password, *role)
	// Stopped by a signal, the server returns and the deferred removal of the state folder runs (log.Fatal would skip it).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	// R-API-27: the landing view's numbers come from a pretend /proc and /sys under the state folder, read by the daemon's own reader
	svc.Overview = &overview.History{Every: overview.DefaultEvery}
	fh, err := newFakeHost(filepath.Join(state, "host"), doc)
	if err == nil {
		err = fh.run(ctx, svc)
	}
	if err != nil {
		log.Printf("dmzd-uidemo: no overview: %v", err)
	}
	srv := &http.Server{Handler: logged(serial(h))}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Print(err)
	}
}

// loadExample merges the example's node file and dmzd.yml into one document, as the daemon reads the two-file layout.
// loadExample reads an example's node.yml (or node-a.yml) and dmzd.yml, and their merged document.
func loadExample(dir string) (doc, node, shared []byte, err error) {
	shared, err = os.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if err != nil {
		return nil, nil, nil, err
	}
	for _, n := range []string{"node.yml", "node-a.yml"} {
		node, err = os.ReadFile(filepath.Join(dir, n))
		if err == nil {
			doc, err = config.Merge(node, shared)
			return doc, node, shared, err
		}
	}
	return nil, nil, nil, fmt.Errorf("%s: no node.yml or node-a.yml", dir)
}

// newManager is an apply manager whose commands are answered by a fake and whose files live in memory (the API tests' service, server_test.go).
func newManager(nics []nic) (*apply.Manager, *apply.MemFS, *apply.FakeRunner) {
	run := &apply.FakeRunner{}
	mem := apply.NewMemFS()
	run.OnFunc(`openssl rand -base64 32 > /etc/dmz/dns-console.key`, func() apply.Result {
		mem.Put("/etc/dmz/dns-console.key", "demo-key\n", 0o600) // what the shell command makes on a box
		return apply.Result{}
	})
	run.On(`^nft list table inet dmz`, apply.Result{Code: 1})
	run.On(`^ip -d -j link show`, apply.Result{Stdout: "[]"})
	run.On(`^dnsdist -C /etc/dmz/dns-client\.lua -c -e dmzReload\(\)`, apply.Result{Stdout: "reloaded\n"}) // as the running dnsdist answers (R-APPLY-30)
	links, _ := json.Marshal(nics)
	run.On(`^ip -j link show`, apply.Result{Stdout: string(links)})
	opt := apply.DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	units := &unitRunner{FakeRunner: run, enabled: map[string]bool{}, active: map[string]bool{}}
	return apply.NewManager(opt, mem, units, apply.RealClock{}, "demo", nil), mem, run
}

// wgKey answers `wg genkey` and `wg pubkey` as wg does (X25519, base64), so a tunnel on the pretend box has a real key pair.
func wgKey(verb, stdin string) apply.Result {
	switch verb {
	case "genkey":
		k, err := ecdh.X25519().GenerateKey(rand.Reader)
		if err != nil {
			return apply.Result{Code: 1, Stderr: err.Error()}
		}
		return apply.Result{Stdout: base64.StdEncoding.EncodeToString(k.Bytes()) + "\n"}
	case "pubkey":
		raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(stdin))
		if err != nil {
			return apply.Result{Code: 1, Stderr: "Key is not the correct length or format"}
		}
		k, err := ecdh.X25519().NewPrivateKey(raw)
		if err != nil {
			return apply.Result{Code: 1, Stderr: "Key is not the correct length or format"}
		}
		return apply.Result{Stdout: base64.StdEncoding.EncodeToString(k.PublicKey().Bytes()) + "\n"}
	}
	return apply.Result{Code: 1, Stderr: "wg " + verb + ": not faked"}
}

// nic is one line of `ip -j link show`.
type nic struct {
	Name string `json:"ifname"`
	MAC  string `json:"address"`
}

// nicsOf is the NICs a box built for the example has, already renamed as the document asks (as after the first apply and a reboot), so the
// apply does not stop at "not named as configured yet": the links the apply itself expects (apply.ExtrasFromModel: the WAN, or its underlay
// on a shared WAN, each zone, uplink, the HA link and each ethernet link), each that names a MAC. A document that does not resolve falls back
// to the WAN and the LAN zones as written.
func nicsOf(doc []byte) []nic {
	if parsed, err := config.Parse(doc); err == nil {
		if m, err := model.Resolve(parsed); err == nil {
			var out []nic
			for _, l := range apply.ExtrasFromModel(m).Links {
				if l.Mac != "" {
					out = append(out, nic{l.Name, l.Mac})
				}
			}
			return out
		}
	}
	type iface struct {
		Name  string `yaml:"name"`
		Match struct {
			MAC string `yaml:"mac"`
		} `yaml:"match"`
	}
	var d struct {
		Wan iface     `yaml:"wan"`
		Lan yaml.Node `yaml:"lan"`
	}
	if yaml.Unmarshal(doc, &d) != nil {
		return nil
	}
	var lans []iface
	if d.Lan.Kind == yaml.SequenceNode {
		_ = d.Lan.Decode(&lans)
	} else {
		var one iface
		if d.Lan.Decode(&one) == nil {
			lans = []iface{one}
		}
	}
	var out []nic
	for _, i := range append([]iface{d.Wan}, lans...) {
		if i.Name != "" && i.Match.MAC != "" {
			out = append(out, nic{i.Name, i.Match.MAC})
		}
	}
	return out
}

// unitRunner remembers what systemctl enabled and started, as a box does: without it every apply would enable and start every unit again and
// the command log would not show what a change does. Every command still goes to the fake, which logs it.
type unitRunner struct {
	*apply.FakeRunner
	mu              sync.Mutex
	enabled, active map[string]bool
}

func (u *unitRunner) Run(ctx context.Context, c apply.Cmd) apply.Result {
	r := u.FakeRunner.Run(ctx, c)
	if len(c.Argv) == 2 && c.Argv[0] == "wg" {
		return wgKey(c.Argv[1], c.Stdin)
	}
	f := strings.Fields(c.String())
	if len(f) < 3 || f[0] != "systemctl" {
		return r
	}
	unit := f[len(f)-1]
	u.mu.Lock()
	defer u.mu.Unlock()
	switch f[1] {
	case "is-enabled":
		if u.enabled[unit] {
			return apply.Result{Stdout: "enabled\n"}
		}
		return apply.Result{Stdout: "disabled\n", Code: 1}
	case "is-active":
		if u.active[unit] {
			return apply.Result{Stdout: "active\n"}
		}
		return apply.Result{Stdout: "inactive\n", Code: 3}
	case "enable", "disable":
		u.enabled[unit] = f[1] == "enable"
	case "start", "restart", "stop":
		u.active[unit] = f[1] != "stop"
	}
	return r
}

// seed applies and confirms the example through the API, as the page does (plan, apply with the plan's hash, confirm), so the pretend box
// starts as a box running the example.
func seed(h http.Handler, doc []byte) error {
	call := func(path string, body []byte, out any) error {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("POST", path, bytes.NewReader(body)))
		if rec.Code != http.StatusOK {
			return fmt.Errorf("%s: %d %s", path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
		return json.Unmarshal(rec.Body.Bytes(), out)
	}
	var plan struct{ Hash string }
	if err := call("/v1/plan", doc, &plan); err != nil {
		return err
	}
	body, _ := json.Marshal(map[string]any{"document": string(doc), "hash": plan.Hash, "window_minutes": 5, "save": true})
	var applied struct{ Pending struct{ ID string } }
	if err := call("/v1/apply", body, &applied); err != nil {
		return err
	}
	body, _ = json.Marshal(map[string]string{"id": applied.Pending.ID})
	var confirmed map[string]any
	return call("/v1/confirm", body, &confirmed)
}

// inspect adds the read-back routes: what the pretend box holds and what it would have run.
func inspect(h *http.ServeMux, mem *apply.MemFS, run *apply.FakeRunner) {
	h.HandleFunc("GET /demo/files", func(w http.ResponseWriter, _ *http.Request) {
		type file struct {
			Path string `json:"path"`
			Size int    `json:"size"`
		}
		out := []file{}
		for _, p := range mem.Paths() {
			c, _ := mem.Content(p)
			out = append(out, file{p, len(c)})
		}
		writeJSON(w, out)
	})
	h.HandleFunc("GET /demo/file", func(w http.ResponseWriter, r *http.Request) {
		c, ok := mem.Content(r.URL.Query().Get("path"))
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(c))
	})
	h.HandleFunc("GET /demo/commands", func(w http.ResponseWriter, r *http.Request) {
		all := run.Ran("") // every logged command
		since, _ := strconv.Atoi(r.URL.Query().Get("since"))
		if since < 0 || since > len(all) {
			since = len(all)
		}
		writeJSON(w, map[string]any{"total": len(all), "commands": all[since:]})
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// serial runs one request at a time: the pretend box's MemFS has no lock of its own.
func serial(next http.Handler) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		next.ServeHTTP(w, r)
	})
}

// noStore sets the headers of the daemon's own /ui/ route: the same CSP, so the demo refuses what the box refuses; no-store also makes an
// edit show on the next reload.
// demoStatus answers the status routes' commands as the pretend box would: chrony synchronised, and `ip -j addr show` with the example's NICs, each with
// the address the document gives it (a WAN on DHCP gets a documentation address), plus one spare port.
func demoStatus(doc []byte) *apply.FakeRunner {
	r := &apply.FakeRunner{}
	addrs := map[string]string{}
	var d struct {
		Wan struct {
			Name    string `yaml:"name"`
			Address string `yaml:"address"`
		} `yaml:"wan"`
		Lan []struct {
			Name    string `yaml:"name"`
			Address string `yaml:"address"`
		} `yaml:"lan"`
	}
	_ = yaml.Unmarshal(doc, &d)
	addrs[d.Wan.Name] = d.Wan.Address
	if d.Wan.Address == "dhcp" {
		addrs[d.Wan.Name] = "198.51.100.23/24"
	}
	for _, l := range d.Lan {
		addrs[l.Name] = l.Address
	}
	type ai struct {
		Local     string `json:"local"`
		Prefixlen int    `json:"prefixlen"`
	}
	type link struct {
		Name     string `json:"ifname"`
		MAC      string `json:"address"`
		State    string `json:"operstate"`
		MTU      int    `json:"mtu"`
		AddrInfo []ai   `json:"addr_info"`
	}
	links := []link{{Name: "lo", State: "UNKNOWN", MTU: 65536, AddrInfo: []ai{{"127.0.0.1", 8}}}}
	for _, n := range nicsOf(doc) {
		l := link{Name: n.Name, MAC: n.MAC, State: "UP", MTU: 1500, AddrInfo: []ai{}}
		if a, p, ok := strings.Cut(addrs[n.Name], "/"); ok {
			bits, _ := strconv.Atoi(p)
			l.AddrInfo = append(l.AddrInfo, ai{a, bits})
		}
		links = append(links, l)
	}
	links = append(links, link{Name: "enp5s0", MAC: "aa:bb:cc:dd:ee:99", State: "DOWN", MTU: 1500, AddrInfo: []ai{}})
	b, _ := json.Marshal(links)
	r.On(`^ip -j addr show$`, apply.Result{Stdout: string(b)})
	r.On(`^chronyc -c tracking`, apply.Result{Stdout: "A29FC87B,time.cloudflare.com,3,1765800000.1,-0.000214,0.000031,0.0002,-1.2,0.001,0.02,0.012,0.002,64.4,Normal\n"})
	return r
}

// demoTLS marks a secret write as if it came over TLS, so the page's key fields can be tried on the plain-HTTP demo (a box takes a secret only over TLS,
// R-SEC-43), and so may a new IPsec site's key (R-API-32). Only those routes: a session cookie made over a TLS request would be Secure, and the browser would not send it back over HTTP. The secret lands
// in the demo's state folder, removed when the demo stops.
func demoTLS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/v1/secrets/")) || (r.Method == "POST" && r.URL.Path == api.VPNSitePath) {
			r.TLS = &tls.ConnectionState{}
		}
		next.ServeHTTP(w, r)
	})
}

func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

func logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/ui/") {
			log.Printf("%s %s", r.Method, r.URL.Path)
		}
		next.ServeHTTP(w, r)
	})
}

// refuseOnABox is R-SEC-55: the demo serves a known password over plain HTTP, so it refuses to start as root or where dmzd lives or runs (its
// configuration or runtime folder, or a process named dmzd), and says why. root is "/" except in tests.
func refuseOnABox(euid int, root string) string {
	if euid == 0 {
		return "refusing to run as root: this is a development tool with a known password; run it as an ordinary user on a workstation"
	}
	for _, p := range []string{"/etc/dmz", "/run/dmz"} {
		if _, err := os.Stat(filepath.Join(root, p)); err == nil {
			return "refusing to run where dmzd is installed (" + p + " exists): this is a development tool with a known password, never for a firewall"
		}
	}
	comms, _ := filepath.Glob(filepath.Join(root, "proc", "[0-9]*", "comm"))
	for _, c := range comms {
		if b, err := os.ReadFile(c); err == nil && strings.TrimSpace(string(b)) == "dmzd" {
			return "refusing to run beside a running dmzd: this is a development tool with a known password, never for a firewall"
		}
	}
	return ""
}
