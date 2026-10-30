// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd renders and applies a firewall/router configuration.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr *os.File) int {
	if len(args) == 0 {
		fmt.Fprintln(stderr, "usage: dmzd render --config FILE --out DIR | dmzd serve [--socket PATH] [--config FILE] | dmzd --version")
		return 2
	}
	switch args[0] {
	case "--version", "version":
		fmt.Fprintf(stdout, "dmzd %s\n", version.Version)
		return 0
	case "render":
		return cmdRender(args[1:], stderr)
	case "serve":
		return cmdServe(args[1:], stderr)
	}
	fmt.Fprintf(stderr, "dmzd: unknown command %q\n", args[0])
	return 2
}

// cmdRender writes the rendered files of a config and plan.json into DIR in the golden layout (the install path with "/" written as "__").
func cmdRender(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "the gateway.yml to render (default: the configured path)")
	out := fs.String("out", "", "the directory to write the golden layout to")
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

// cmdServe runs the management API on a root-only unix socket (docs/design/overlay-api-v2.md S2): plan, apply with the rollback timer, confirm.
// A pending apply from before a restart is picked up, and one past its deadline is rolled back (Q-APPLY-3).
func cmdServe(args []string, stderr *os.File) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(stderr)
	sock := fs.String("socket", "/run/dmz/dmzd.sock", "the unix socket to listen on (mode 0600)")
	cfgPath := fs.String("config", "", "the gateway.yml (default: the configured path)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *cfgPath == "" {
		*cfgPath = config.Path(os.Getenv)
	}
	mgr := apply.NewManager(apply.DefaultOptions(), apply.OSFS{}, apply.OSRunner{}, apply.RealClock{}, version.Version, stderr)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := mgr.Load(); err != nil {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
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
	srv := &http.Server{Handler: api.Handler(&api.Service{Mgr: mgr, ConfigPath: *cfgPath, Version: version.Version})}
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()
	fmt.Fprintf(stderr, "dmzd %s: API on %s\n", version.Version, *sock)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintf(stderr, "dmzd: %v\n", err)
		return 1
	}
	return 0
}
