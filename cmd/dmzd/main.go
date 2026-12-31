// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd renders and applies a firewall/router configuration.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/doctor"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/migrate"
	_ "git.ashbyte.com/Firewallers/dmzd/internal/ctl/selftest"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	"git.ashbyte.com/Firewallers/dmzd/internal/expiry"
	"git.ashbyte.com/Firewallers/dmzd/internal/garp"
	"git.ashbyte.com/Firewallers/dmzd/internal/halog"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwansel"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/dnsnames"
	"git.ashbyte.com/Firewallers/dmzd/internal/emergency"
	"git.ashbyte.com/Firewallers/dmzd/internal/journal"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/overview"
	"git.ashbyte.com/Firewallers/dmzd/internal/remote"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() {
	banner.Main("dmzd")
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: dmzd render --config FILE --out DIR | dmzd serve [--socket PATH] [--config FILE] | dmzd proxy --scope S --name N | dmzd dns-names | dmzd dns-kick | dmzd completion bash | dmzd --version")
		return 2
	}
	switch args[0] {
	case "--version", "version":
		fmt.Fprintf(stdout, "dmzd %s\n", version.Version)
		return 0
	case "completion":
		return cmdCompletion(args[1:], stdout, stderr)
	case "render":
		return cmdRender(args[1:], stderr)
	case "serve":
		return cmdServe(args[1:], stderr)
	case "dns-names":
		return cmdDNSNames(stderr)
	case "dns-hook":
		return cmdDNSHook(args[1:], stderr)
	case "dns-kick":
		return cmdDNSKick(stderr)
	case "token":
		return cmdToken(args[1:], stdout, stderr)
	case "proxy":
		return cmdProxy(args[1:], stderr)
	}
	fmt.Fprintf(stderr, "dmzd: unknown command %q\n", args[0])
	return 2
}

// serveOptions are the daemon's apply options: the defaults of R-APPLY-2, with the switches dmzd serve offers.
func serveOptions(noResolvConf bool) apply.Options {
	o := apply.DefaultOptions()
	o.NoInstall = true                       // R-APPLY-64 (Q-FED-8): the daemon installs no package; dmzctl apply installs them first
	if f := distro.FromRoot(nil); f != nil { // R-APPLY-3: the daemon applies as the family of the host it runs on; an unknown host keeps the default
		o.OSFamily = f.OSFamily
	}
	if noResolvConf {
		o.ManageResolvConf = false
	}
	return o
}

// cmdRender writes the rendered files of a config and plan.json into DIR in the golden layout (the install path with "/" written as "__").
func cmdRender(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the configuration file to render (default: the configured path)")
	out := fs.String("out", "", "the directory to write the golden layout to")
	if clicomplete.Stop(fs) {
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *out == "" {
		fmt.Fprintln(stderr, "dmzd render: --out DIR is required")
		return 2
	}
	if *cfgPath == "" {
		*cfgPath = config.Path(os.Getenv)
	}
	doc, err := config.Load(*cfgPath)
	if err != nil {
		fmt.Fprintf(stderr, "dmzd: cannot read %s: %v\n", *cfgPath, err)
		return 1
	}
	m, err := model.Resolve(doc)
	if err != nil {
		if ce, ok := err.(*model.ConfigError); ok {
			fmt.Fprintf(stderr, "dmzd: %s is invalid:\n", *cfgPath)
			for _, e := range ce.Errors {
				fmt.Fprintf(stderr, "  - %s\n", e)
			}
			return 1
		}
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	for name, content := range render.Render(m).Snapshot() {
		if err := os.WriteFile(filepath.Join(*out, name), content, 0o644); err != nil {
			fmt.Fprintf(stderr, "dmzd: %v\n", err)
			return 1
		}
	}
	return 0
}

// cmdServe runs the management API on a root-only unix socket (docs/dev/design/overlay-api-v2.md S2): plan, apply with the rollback timer, confirm.
// A pending apply from before a restart is picked up, and one past its deadline is rolled back (Q-APPLY-3).
func cmdServe(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("socket", "/run/dmz/dmzd.sock", "the unix socket to listen on (mode 0600)")
	cfgPath := fs.String("config", "", "the configuration file (default: the configured path)")
	listen := fs.String("listen", "", "also serve TLS with bearer tokens on this address (an interface address of the LAN, management or overlay network, never a wildcard)")
	tokenFile := fs.String("tokens", "/etc/dmz/api-tokens.json", "the token file (see dmzd token)")
	certFile := fs.String("cert", "/etc/dmz/api.crt", "the TLS certificate of the network listener (a self-signed one is made when missing)")
	keyFile := fs.String("key", "/etc/dmz/api.key", "its private key")
	noResolv := fs.Bool("no-resolv-conf", false, "leave /etc/resolv.conf alone (a harness or an operator who keeps it by hand; dmz_manage_resolv_conf=false, R-APPLY-2)")
	auditFile := fs.String("audit", "/var/log/dmz/api-audit.log", "the audit log of plans, applies, confirms and rollbacks")
	if clicomplete.Stop(fs) {
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	followLayout := *cfgPath == "" // R-CFG-59: without --config the daemon follows the layout on disk, which an apply may split while it runs
	if followLayout {
		*cfgPath = config.Path(os.Getenv)
	}
	var lnIP net.IP
	if *listen != "" {
		ip, err := api.CheckListenAddr(*listen)
		if err != nil {
			fmt.Fprintf(stderr, "dmzd: %v\n", err)
			return 2
		}
		// R-API-8: refuse a WAN-side address; the port is free. A document that cannot be read gives no WAN addresses to compare, so only the
		// wildcard check applies then.
		if doc, lerr := config.Load(*cfgPath); lerr == nil {
			if m, merr := model.Resolve(doc); merr == nil {
				if err := api.CheckListenNotWAN(ip, api.WanSideAddrs(m)); err != nil {
					fmt.Fprintf(stderr, "dmzd: %v\n", err)
					return 2
				}
			}
		}
		lnIP = ip
	}
	// R-LOG-12: the applies and the emergency listener run their commands through the operations journal, which follows the switch at each command
	jrun := &journal.LiveRunner{Inner: apply.OSRunner{}, Root: os.Getenv("DMZ_ROOT"), Env: os.Getenv, Prog: "dmzd serve"}
	mgr := apply.NewManager(serveOptions(*noResolv), apply.OSFS{}, jrun, apply.RealClock{}, version.Version, stderr)
	mgr.Points = func(reason string) { // R-CLI-55: a restore point before an apply and at every confirm; a failure is one stderr line
		restorepoint.Safe("", reason, time.Now(), stderr, restorepoint.Options{})
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := mgr.RecoverAtBoot(ctx); err != nil {
		fmt.Fprintf(stderr, "dmzd: boot recovery: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(filepath.Dir(*sock), 0o755); err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	_ = os.Remove(*sock)
	ln, err := net.Listen("unix", *sock)
	if err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	if err := os.Chmod(*sock, 0o600); err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	svc := &api.Service{Mgr: mgr, ConfigPath: *cfgPath, TokensPath: *tokenFile, Root: os.Getenv("DMZ_ROOT"), Version: version.Version, PairProtocol: pairProtocolFromEnv(os.Getenv, stderr),
		Migrations: migrate.ForDaemon(os.Getenv("DMZ_ROOT"))} // R-MIG-28
	if followLayout {
		svc.ResolveConfig = func() string { return config.Path(os.Getenv) }
	}
	host, _ := os.Hostname()
	svc.Observe(apply.OSRunner{}, "", host)
	go svc.Watch(ctx, 10*time.Second)
	svc.Overview = &overview.History{Every: overview.DefaultEvery} // R-API-27: the web page's landing view, in memory only
	go svc.WatchOverview(ctx, &overview.Reader{}, overview.DefaultEvery)
	// R-NET-15 (Q-NET-10): the static WAN addresses are announced with gratuitous ARP when the WAN's carrier comes up (a cutover moves the cable) and at the start
	go garp.Watch(ctx, svc.WanAnnounceTarget, func(dev string) bool { return garp.Carrier(os.Getenv("DMZ_ROOT"), dev) },
		func(ctx context.Context, t garp.Target) {
			for _, err := range garp.Announce(ctx, t.Dev, t.Addrs, garp.Send, garp.Sleep) {
				fmt.Fprintf(stderr, "dmzd: %v\n", err)
			}
			fmt.Fprintf(stderr, "dmzd: announced %v on %s with gratuitous ARP (carrier up, R-NET-15)\n", t.Addrs, t.Dev)
		}, time.Second, 30*time.Second)
	// multiwan.md section 3 (Q-RT-3): the selector checks each member and writes the active set into mwan_pick; with no uplinks it does nothing
	svc.Uplinks = mwansel.New(mwansel.OS{Run: apply.OSRunner{}, Root: os.Getenv("DMZ_ROOT"), Log: func(f string, a ...any) { fmt.Fprintf(stderr, "dmzd: "+f+"\n", a...) }})
	go svc.Uplinks.Run(ctx, svc.UplinkTargets, 10*time.Second, 5*time.Second)
	go svc.CheckBoot(ctx, apply.OSRunner{}, api.BootTime()) // R-ALERT-9: once per boot, after it has finished
	// R-CLI-38: runtime switches with --for are reverted by `dmzctl expire run`, which this loop starts when a deadline has passed (also the first thing after a restart)
	go expiry.Loop(ctx, &expiry.Store{Path: filepath.Join(os.Getenv("DMZ_ROOT"), paths.ExpiryFile)}, dmzctlPath(), 30*time.Second, time.Now, nil,
		func(f string, a ...any) { fmt.Fprintf(stderr, f+"\n", a...) })
	audit := &api.Audit{Path: *auditFile}
	_ = os.MkdirAll(filepath.Dir(*auditFile), 0o750)
	go svc.RunKeyPulls(context.Background(), api.SleepCtx) // Q-HA-8, Q-HA-45: a backup takes the primary's tunnel keys at its start and retries a failed pull (silent on every other node)
	// R-CLI-58: the emergency listener. A listener left behind by a crashed daemon is removed now; the manager ends an expired one and restores its rule
	// after an apply (a tick every 5 s). Its token file lives in /run/dmz and holds only the hash (R-SEC-45).
	runDir := filepath.Join(os.Getenv("DMZ_ROOT"), paths.RunDir)
	emTokens := &api.Tokens{Path: filepath.Join(runDir, "emergency-tokens.json")}
	emPort := 8443
	emListen := *listen
	if emListen == "" {
		emListen = configListen(*cfgPath)
	}
	if _, p, err := net.SplitHostPort(emListen); err == nil {
		if n, err := strconv.Atoi(p); err == nil {
			emPort = n
		}
	}
	em := &emergency.Manager{
		Run: jrun, Now: time.Now, Path: filepath.Join(os.Getenv("DMZ_ROOT"), paths.EmergencyFile), Port: emPort,
		Mint:   func() (string, error) { s, _, err := emTokens.Create("emergency", "apply"); return s, err },
		Revoke: func() { _ = os.Remove(emTokens.Path) },
		Serve:  api.EmergencyServe(api.Handler(svc), emTokens, audit, runDir),
		// R-CLI-58: a restart with time left re-establishes the listener with its old token (only the hash is on disk); the log line never holds a token
		Log: func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) },
		HaveToken: func() bool {
			_, err := os.Stat(emTokens.Path)
			return err == nil
		},
		Wan: func() []netip.Addr {
			if doc, err := config.Load(*cfgPath); err == nil {
				if m, err := model.Resolve(doc); err == nil {
					return api.WanSideAddrs(m)
				}
			}
			return nil
		},
	}
	em.Recover(ctx)
	svc.Emergency = em
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				em.Tick(ctx)
			}
		}
	}()
	// R-HA-56 (Q-HA-53): keepalived and the HA scripts log to a tmpfs file, never to the journal directly; this copies the file into the journal
	// without waiting (a journal that does not read costs a retry here, never a failover step)
	go forwardHALog(ctx, &halog.Forwarder{Path: os.Getenv("DMZ_ROOT") + paths.HALogFile, PosPath: os.Getenv("DMZ_ROOT") + paths.HALogPos, Send: &halog.Journal{}},
		func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) })
	srv := api.Harden(&http.Server{Handler: audit.Middleware("root(socket)", api.TrustScopeHeader(api.Handler(svc)))})
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	// R-API-20: with the pair CA on this node, its API certificate is the CA's, issued now (before any listener opens) and renewed when it nears its
	// end or the document in force names an address it lacks; checked every hour and at once when the document in force changes
	pc := &api.PairCert{Root: os.Getenv("DMZ_ROOT"), CertFile: *certFile, KeyFile: *keyFile, Live: svc.LiveDocument,
		Log: func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) }}
	pc.Tick()
	go followPairCert(ctx, pc, svc.LiveDocument, 5*time.Second, time.Hour)
	web := webauth.New(paths.RP(svc.Root, webauth.UsersPath)) // R-API-25: the web users' sessions, shared by the network listeners
	if lnIP != nil {
		cert, err := api.EnsureCert(*certFile, *keyFile, lnIP)
		if err != nil {
			fmt.Fprintf(stderr, "dmzd: TLS certificate: %v\n", err)
			return 1
		}
		ns := api.NetworkServerWeb(*listen, cert, &api.Tokens{Path: *tokenFile}, web, audit, api.Handler(svc))
		api.ReloadCert(ns, *certFile, *keyFile) // R-API-20
		go func() { <-ctx.Done(); _ = ns.Shutdown(context.Background()) }()
		go func() {
			if err := ns.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
				fmt.Fprintf(stderr, "dmzd: network listener: %v\n", err)
			}
		}()
		fmt.Fprintf(stderr, "dmzd: API on https://%s (bearer tokens and web sessions)\n", *listen)
	}
	if lnIP == nil { // R-API-14 (Q-API-3): without --listen, the listener follows api.listen of the applied document, checked every 5 s
		nl := &api.Listener{CertFile: *certFile, KeyFile: *keyFile, Tokens: &api.Tokens{Path: *tokenFile}, Web: web, Audit: audit, Handler: api.Handler(svc),
			Log: func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) }}
		go followAPIListen(ctx, nl, *cfgPath, 5*time.Second)
	} else if want := configListen(*cfgPath); want != "" && want != *listen {
		fmt.Fprintf(stderr, "dmzd: --listen %s is given; api.listen %s in the document is not used\n", *listen, want)
	}
	// R-OVL-7: the API on the admin overlay, on each path's own overlay address, beside --listen and api.listen; it follows the document's admin section
	ol := &api.OverlayListeners{Skip: *listen, New: func() *api.Listener {
		return &api.Listener{CertFile: *certFile, KeyFile: *keyFile, Tokens: &api.Tokens{Path: *tokenFile}, Web: web, Audit: audit, Handler: api.Handler(svc),
			Log: func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) }}
	}}
	go followOverlay(ctx, ol, svc.LiveDocument, 5*time.Second)
	// R-SEC-48 (Q-WEB-11): while provisioning is on, the API on 127.0.0.1:8443 for the webbs unit's token only, which counts as root on the box
	pl := &api.Listener{CertFile: *certFile, KeyFile: *keyFile, Tokens: &api.Tokens{Path: filepath.Join(os.Getenv("DMZ_ROOT"), paths.ProvisionTokens)}, Audit: audit,
		Handler: api.AsLocalRoot(api.Handler(svc)), Source: "provisioning", Provisioning: true, Log: func(s string) { fmt.Fprintln(stderr, "dmzd: "+s) }}
	go followProvision(ctx, pl, os.Getenv("DMZ_ROOT"), time.Now, 5*time.Second)
	fmt.Fprintf(stderr, "dmzd %s: API on %s\n", version.Version, *sock)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	return 0
}

// configListen is api.listen of the document at path, "" when it has none; ok is false when the document cannot be read or is invalid.
func configListenOK(path string) (string, bool) {
	doc, err := config.Load(path)
	if err != nil {
		return "", false
	}
	m, err := model.Resolve(doc)
	if err != nil {
		return "", false
	}
	if m.API == nil {
		return "", true
	}
	return m.API.Listen, true
}

func configListen(path string) string { s, _ := configListenOK(path); return s }

// followAPIListen keeps nl on api.listen (R-API-14): at start and then every tick, so an apply, a confirm and a rollback move or close the listener without a
// restart, and an address that is not up yet at boot is bound as soon as it is. A document that cannot be read keeps the listener as it is.
func followAPIListen(ctx context.Context, nl *api.Listener, path string, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var seen time.Time
	var seenSize int64 = -1
	want, have := "", false
	for {
		if fi, err := os.Stat(path); err == nil && (!fi.ModTime().Equal(seen) || fi.Size() != seenSize) { // read the document only when it changed
			if w, ok := configListenOK(path); ok {
				want, have = w, true
				seen, seenSize = fi.ModTime(), fi.Size()
			}
		}
		if have {
			nl.Reconcile(want) // also retries a bind that failed
		}
		select {
		case <-ctx.Done():
			nl.Close()
			return
		case <-t.C:
		}
	}
}

// overlayAddrsOf is the overlay listen addresses of a document (R-OVL-7); ok is false when it cannot be read or is invalid.
func overlayAddrsOf(doc []byte) ([]string, bool) {
	v, err := config.Parse(doc)
	if err != nil {
		return nil, false
	}
	m, err := model.Resolve(v)
	if err != nil {
		return nil, false
	}
	return api.OverlayListenAddrs(m), true
}

// followOverlay keeps ol on the overlay addresses of the document in force (R-OVL-7): the one an apply that waits for its confirm put in place, else the
// file (live), so the peer reaches this node through the overlay while both nodes' windows are still open. At start and every tick; the document is
// resolved only when it changed, and every tick retries a bind that failed (the wgadm device not up yet). A document that cannot be read keeps the set.
func followOverlay(ctx context.Context, ol *api.OverlayListeners, live func() ([]byte, error), every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var seen [32]byte
	var want []string
	have := false
	for {
		if b, err := live(); err == nil {
			if sum := sha256.Sum256(b); !have || sum != seen {
				if w, ok := overlayAddrsOf(b); ok {
					want, have, seen = w, true, sum
				}
			}
		}
		if have {
			ol.Reconcile(want)
		}
		select {
		case <-ctx.Done():
			ol.Close()
			return
		case <-t.C:
		}
	}
}

// followPairCert runs the pair CA's check (R-API-20) every `full`, and sooner when the document in force changed (looked at every `every`), so an
// overlay address an apply adds is in the certificate within seconds.
func followPairCert(ctx context.Context, pc *api.PairCert, live func() ([]byte, error), every, full time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	var seen [32]byte
	if b, err := live(); err == nil {
		seen = sha256.Sum256(b)
	}
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		changed := false
		if b, err := live(); err == nil {
			if sum := sha256.Sum256(b); sum != seen {
				seen, changed = sum, true
			}
		}
		if changed || time.Since(last) >= full {
			pc.Tick()
			last = time.Now()
		}
	}
}

// pairProtocolFromEnv is the test hook of R-HA-31: DMZ_PAIR_PROTOCOL=N makes this daemon speak pair protocol N instead of its build's, so a rig can
// run a pair at N and N-1 or two versions apart with one binary. Not documented for operators; an empty or invalid value is ignored (0: the build's version).
func pairProtocolFromEnv(getenv func(string) string, stderr *os.File) int {
	v := getenv("DMZ_PAIR_PROTOCOL")
	if v == "" {
		return 0
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		fmt.Fprintf(stderr, "dmzd: DMZ_PAIR_PROTOCOL=%q ignored (want a whole number)\n", v)
		return 0
	}
	fmt.Fprintf(stderr, "dmzd: pair protocol %d (DMZ_PAIR_PROTOCOL, a test override)\n", n)
	return n
}

// cmdToken manages the API tokens (root, on the token file): create NAME SCOPE (the secret is printed once), list, revoke ID.
func cmdToken(args []string, stdout, stderr *os.File) int {
	fs := flag.NewFlagSet("token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	file := fs.String("tokens", "/etc/dmz/api-tokens.json", "the token file")
	if clicomplete.Stop(fs) {
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	rest := fs.Args()
	tk := &api.Tokens{Path: *file}
	switch {
	case len(rest) == 3 && rest[0] == "create":
		secret, t, err := tk.Create(rest[1], rest[2])
		if err != nil {
			fmt.Fprintf(stderr, "dmzd token: %v\n", err)
			return 1
		}
		fmt.Fprintf(stdout, "%s\n", secret)
		fmt.Fprintf(stderr, "token %s (%s, scope %s) created; the secret above is shown once\n", t.ID, t.Name, t.Scope)
		notifyTokenChange(t.Scope)
		return 0
	case len(rest) == 1 && rest[0] == "list":
		l, err := tk.List()
		if err != nil {
			fmt.Fprintf(stderr, "dmzd token: %v\n", err)
			return 1
		}
		for _, t := range l {
			fmt.Fprintf(stdout, "%s  %-8s %s  %s\n", t.ID, t.Scope, t.Created.Format("2006-01-02"), t.Name)
		}
		return 0
	case len(rest) == 2 && rest[0] == "revoke":
		if err := tk.Revoke(rest[1]); err != nil {
			fmt.Fprintf(stderr, "dmzd token: %v\n", err)
			return 1
		}
		notifyTokenChange("read")
		return 0
	}
	fmt.Fprintln(stderr, "usage: dmzd token [--tokens FILE] create NAME read|plan|apply|admin|peer|events | list | revoke ID")
	return 2
}

// cmdProxy is the forced command of an SSH key (Q-REMOTE-1): HTTP requests on stdin go to the API socket with the key's scope enforced, and are audited
// under the key's name. Nothing is printed on stdout but responses.
func cmdProxy(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	scope := fs.String("scope", "", "the most this key may do: read, plan, apply or admin (required)")
	name := fs.String("name", "", "the key's name in the audit log (required)")
	sock := fs.String("socket", "/run/dmz/dmzd.sock", "the API's unix socket")
	auditFile := fs.String("audit", "/var/log/dmz/api-audit.log", "the audit log")
	if clicomplete.Stop(fs) {
		return 0
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	cfg := remote.ProxyConfig{Scope: *scope, Name: *name, Audit: &api.Audit{Path: *auditFile},
		Dial: func(ctx context.Context) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", *sock)
		}}
	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "dmzd proxy: %v\n", err)
		return 2
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer cancel()
	if err := remote.RunProxy(ctx, cfg, os.Stdin, os.Stdout); err != nil {
		fmt.Fprintf(stderr, "dmzd proxy: %v\n", err)
		return 1
	}
	return 0
}

// cmdDNSNames runs the lease-names daemon (Q-DNS-5, R-DNSN-1..4): the unit dmz-dnsnames.service starts it.
func cmdDNSNames(stderr *os.File) int {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	o := dnsnames.DefaultRunOptions(os.Getenv("DMZ_ROOT"))
	// R-DNSN-4, report-70: a journal that is behind must never hold the engine's lock (rig run 903: names 21 s after the leases)
	logf, stopLog := dnsnames.AsyncLogf(stderr, 4096)
	defer stopLog()
	o.Logf = logf
	if err := dnsnames.Run(ctx, o); err != nil {
		fmt.Fprintf(stderr, "dmzd dns-names: %v\n", err)
		return 1
	}
	return 0
}

// cmdDNSKick is what dnsdist's ExecStartPost runs (Q-DNS-6): dnsdist has just started or been restarted after a crash and holds no lease names, so the names
// daemon is asked to push its table. It returns at once and never holds up dnsdist's start: with no daemon running yet (boot) it only says so.
func cmdDNSKick(stderr *os.File) int {
	if _, err := dnsnames.Call(dnsnames.DefaultRunOptions(os.Getenv("DMZ_ROOT")).Socket, dnsnames.Request{Cmd: "kick"}, 2*time.Second); err != nil {
		fmt.Fprintf(stderr, "dmzd dns-kick: %v\n", err)
		return 1
	}
	return 0
}

// cmdDNSHook is what Kea's run_script hook starts (a developer and diagnostic command and the oracle of the Zig hook's differential test: Kea starts /usr/share/kea/scripts/kea-leaselink, R-DNSN-13, and nothing falls back to this): it hands the lease event
// to the daemon within 2 s and never fails loudly into Kea (R-DNSN-4: a missed event is repaired by the reconcile).
func cmdDNSHook(args []string, stderr *os.File) int {
	if len(args) != 1 {
		fmt.Fprintln(stderr, "usage: dmzd dns-hook <kea hook point>")
		return 2
	}
	evs, err := dnsnames.HookEvents(args[0], os.Getenv)
	if err == nil {
		err = dnsnames.SendHook(dnsnames.DefaultRunOptions(os.Getenv("DMZ_ROOT")).Socket, evs)
	}
	if err != nil {
		fmt.Fprintf(stderr, "dmzd dns-hook: %v\n", err)
		return 1
	}
	return 0
}

// dmzctlPath is the dmzctl the expiry loop runs (R-CLI-38): /usr/bin/dmzctl, or DMZ_CTL (the rig runs a staged build).
func dmzctlPath() string {
	if p := os.Getenv("DMZ_CTL"); p != "" {
		return p
	}
	return "/usr/bin/dmzctl"
}

// completionScript is the bash completion script of dmzd (R-CLI-69). The subcommand table is here, next to the dispatch above; the flags of each
// subcommand come from its own flag definitions (clicomplete.Collect reads them where each command reaches its clicomplete.Stop call).
func completionScript() string {
	fs := clicomplete.Collect(
		func() { cmdRender(nil, os.Stderr) },
		func() { cmdServe(nil, os.Stderr) },
		func() { cmdToken(nil, os.Stdout, os.Stderr) },
		func() { cmdProxy(nil, os.Stderr) },
	)
	root := &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"--version"}}}, Subs: []*clicomplete.Node{
		clicomplete.Sub("render", fs[0]),
		clicomplete.Sub("serve", fs[1]),
		clicomplete.Sub("token", fs[2]),
		clicomplete.Sub("proxy", fs[3]),
		{Name: "dns-names"}, {Name: "dns-hook"}, {Name: "dns-kick"}, {Name: "version"},
		{Name: "completion", ArgVals: []string{"bash"}},
	}}
	return clicomplete.Script("dmzd", root)
}

// cmdCompletion prints the completion script: dmzd completion bash.
func cmdCompletion(args []string, stdout, stderr *os.File) int {
	if len(args) != 1 || args[0] != "bash" {
		fmt.Fprintln(stderr, "usage: dmzd completion bash")
		return 2
	}
	fmt.Fprint(stdout, completionScript())
	return 0
}

// notifyTokenChange asks the running daemon (its root socket) to tell the HA peer to pull the token list (R-API-23). Best effort and silent when no daemon
// runs, the node is not the primary of a pair, or the token's scope stays on its node (the peer and events scopes).
func notifyTokenChange(scope string) {
	if !api.CommonScope(scope) {
		return
	}
	sock := os.Getenv("DMZ_SOCKET")
	if sock == "" {
		sock = "/run/dmz/dmzd.sock"
	}
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := hc.Post("http://dmzd/v1/keys/notify", "application/json", strings.NewReader("{}"))
	if err == nil {
		resp.Body.Close()
	}
}

// provisionListen is the address the provisioning listener serves (R-SEC-48): paths.ProvisionAPIListen while the provisioning state names a window that
// has not ended and the webbs token file exists, else "" (closed).
func provisionListen(root string, now time.Time) string {
	b, err := os.ReadFile(filepath.Join(root, paths.ProvisionState))
	if err != nil {
		return ""
	}
	var st struct {
		Expires time.Time `json:"expires"`
	}
	if json.Unmarshal(b, &st) != nil || !now.Before(st.Expires) {
		return ""
	}
	if _, err := os.Stat(filepath.Join(root, paths.ProvisionTokens)); err != nil {
		return ""
	}
	return paths.ProvisionAPIListen
}

// followProvision keeps pl on provisionListen: at start and every tick, so provision start opens it and provision off or the expiry closes it.
func followProvision(ctx context.Context, pl *api.Listener, root string, now func() time.Time, every time.Duration) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		pl.Reconcile(provisionListen(root, now()))
		select {
		case <-ctx.Done():
			pl.Close()
			return
		case <-t.C:
		}
	}
}

// forwardHALog runs the HA log forwarder every quarter second; an error other than a busy journal is reported once until it changes.
func forwardHALog(ctx context.Context, f *halog.Forwarder, log func(string)) {
	t := time.NewTicker(250 * time.Millisecond)
	defer t.Stop()
	last := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		_, err := f.Step()
		msg := ""
		if err != nil && !errors.Is(err, halog.ErrBusy) {
			msg = "HA log forwarder: " + err.Error()
		}
		if msg != last && msg != "" {
			log(msg)
		}
		last = msg
	}
}
