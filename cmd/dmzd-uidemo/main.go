// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-uidemo serves the web UI over the real API handler on a pretend box, for working on the page (Q-WEB-14, docs/dev/design/web-home.md).
// A development tool: not packaged (packaging/arch/PKGBUILD names the programs it ships), needs no root, and changes nothing on the host. The box is
// one of examples/ (its node.yml and dmzd.yml, merged); every command the API would run goes to a fake runner and every file it writes to memory, so
// validate, plan, apply, confirm and roll back behave as on a box and leave no trace. The page is read from disk at each request, so an edit to
// internal/api/ui shows on a reload.
//
// What an apply did is read back under /demo/: GET /demo/files (every file in the pretend box, with its size), GET /demo/file?path=P (one file's
// content), GET /demo/commands?since=N (the commands the box would have run, from the Nth on). MemFS has no lock, so every request runs alone.
//
//	dmzd-uidemo [--listen 127.0.0.1:8480] [--example standalone] [--ui internal/api/ui]
package main

import (
	"bytes"
	"context"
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

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

func main() {
	banner.Main("dmzd-uidemo")
	listen := flag.String("listen", "127.0.0.1:8480", "address to serve the demo on (plain HTTP; a pretend box, so anyone who can reach it only sees the example)")
	example := flag.String("example", "standalone", "folder under --examples holding node.yml (or node-a.yml) and dmzd.yml")
	examples := flag.String("examples", "examples", "the examples folder")
	uiDir := flag.String("ui", "internal/api/ui", "the page's files, read at each request")
	fresh := flag.Bool("fresh", false, "start from an empty box; by default the example is applied and confirmed first, so a run shows only its own changes")
	flag.Parse()

	doc, err := loadExample(filepath.Join(*examples, *example))
	if err != nil {
		log.Fatalf("dmzd-uidemo: %v", err)
	}
	state, err := os.MkdirTemp("", "dmzd-uidemo-")
	if err != nil {
		log.Fatal(err)
	}
	defer os.RemoveAll(state)
	cfg := filepath.Join(state, "gateway.yml")
	if err := os.WriteFile(cfg, doc, 0o600); err != nil {
		log.Fatal(err)
	}

	mgr, mem, run := newManager()
	svc := &api.Service{
		Mgr:           mgr,
		ConfigPath:    cfg,
		Root:          state,
		Version:       "demo",
		TokensPath:    filepath.Join(state, "api-tokens.json"),
		NamesSocket:   filepath.Join(state, "names.sock"), // nothing listens: no lease names
		NodeExporter:  "http://127.0.0.1:1/",              // nothing listens: no node metrics
		CaptureRunner: &apply.FakeRunner{},                // never tcpdump on this host
	}
	apiH := api.TrustScopeHeader(api.Handler(svc)) // no header: the caller is root on the pretend box, as dmzctl on the socket
	if !*fresh {
		if err := seed(apiH, doc); err != nil {
			log.Fatalf("dmzd-uidemo: applying the example: %v", err)
		}
		run.Log = nil // nothing else runs yet: the log starts at the seeded box
	}
	h := http.NewServeMux()
	h.Handle("/ui/", noStore(http.StripPrefix("/ui/", http.FileServer(http.Dir(*uiDir)))))
	h.Handle("/", apiH)
	inspect(h, mem, run)

	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("dmzd-uidemo: example %s, page from %s\n  open http://%s/ui/\n", *example, *uiDir, ln.Addr())
	// Stopped by a signal, the server returns and the deferred removal of the state folder runs (log.Fatal would skip it).
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: logged(serial(h))}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		log.Print(err)
	}
}

// loadExample merges the example's node file and dmzd.yml into one document, as the daemon reads the two-file layout.
func loadExample(dir string) ([]byte, error) {
	shared, err := os.ReadFile(filepath.Join(dir, "dmzd.yml"))
	if err != nil {
		return nil, err
	}
	for _, n := range []string{"node.yml", "node-a.yml"} {
		node, err := os.ReadFile(filepath.Join(dir, n))
		if err == nil {
			return config.Merge(node, shared)
		}
	}
	return nil, fmt.Errorf("%s: no node.yml or node-a.yml", dir)
}

// newManager is an apply manager whose commands are answered by a fake and whose files live in memory (the API tests' service, server_test.go).
func newManager() (*apply.Manager, *apply.MemFS, *apply.FakeRunner) {
	run := &apply.FakeRunner{}
	mem := apply.NewMemFS()
	run.OnFunc(`openssl rand -base64 32 > /etc/dmz/dns-console.key`, func() apply.Result {
		mem.Put("/etc/dmz/dns-console.key", "demo-key\n", 0o600) // what the shell command makes on a box
		return apply.Result{}
	})
	run.On(`^nft list table inet dmz`, apply.Result{Code: 1})
	run.On(`^ip -d -j link show`, apply.Result{Stdout: "[]"})
	run.On(`^ip -j link show`, apply.Result{Stdout: `[{"ifname":"wan0","address":"aa:bb:cc:dd:ee:01"},{"ifname":"lan0","address":"aa:bb:cc:dd:ee:02"}]`})
	opt := apply.DefaultOptions()
	opt.ManagePackages, opt.ManageResolvConf = false, false
	units := &unitRunner{FakeRunner: run, enabled: map[string]bool{}, active: map[string]bool{}}
	return apply.NewManager(opt, mem, units, apply.RealClock{}, "demo", nil), mem, run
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
func noStore(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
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
