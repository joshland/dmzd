// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

// workstationHint (R-WEB-56) tells an admin on a machine that is not a dmzd node that --workstation exists. It never changes the mode.
func workstationHint() {
	if _, err := os.Stat("/etc/dmz"); err == nil {
		return
	}
	fmt.Fprintln(os.Stderr, "dmzd-webbs: this machine is not a dmzd node (no /etc/dmz); to set up nodes from here run: dmzd-webbs --workstation")
}

// workstation runs `dmzd-webbs --workstation` (R-WEB-56): a unix socket (0600, folder 0700) and the loopback address, no node, no pairing, no
// install; the endings are the Terraform plan, a saved gateway.yml per node and the targets of R-WEB-57.
func workstation(args []string) (code int) {
	fs := flag.NewFlagSet("dmzd-webbs --workstation", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8444", "loopback address for a browser")
	sock := fs.String("socket", "", "unix socket (default $XDG_RUNTIME_DIR/dmzd-webbs.sock, else ~/.dmzd/webbs.sock)")
	out := fs.String("out", ".", "folder the draft gateway.yml is written to")
	if clicomplete.Stop(fs) {
		return 0
	}
	_ = fs.Parse(args)
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "dmzd-webbs: run it as a regular user")
		return 1
	}
	home, err := webbs.SystemHome()
	if err != nil {
		return fail(err)
	}
	state, err := stateDir()
	if err != nil {
		return fail(err)
	}
	if *sock == "" {
		*sock = webbs.SocketPath(os.Getenv, home)
	}
	var srv *webbs.Server
	srv, err = webbs.New(webbs.Options{
		Listen: *listen, OutDir: *out, StateDir: state, Workstation: true, Socket: *sock, KnownHosts: webbs.DefaultKnownHosts(home),
		Ready: func(fp string) {
			fmt.Printf("dmzd-webbs %s, workstation mode (no node is held here)\n", version.Version)
			fmt.Printf("  browser: https://%s/  (certificate SHA-256 %s)\n", *listen, fp)
			fmt.Printf("  socket:  curl --unix-socket %s http://localhost/   (mode 0600)\n", *sock)
			if srv.CodeFree() { // R-WEB-74
				fmt.Printf("  login:   none for this account; another account on this machine types the code %s\n", srv.Code())
			} else {
				fmt.Printf("  login code: %s\n", srv.Code())
			}
			fmt.Println("  endings: a Terraform plan, a saved gateway.yml per node; connect to a node from step 1 (it needs `dmzctl probe enable --key FILE` on the node)")
		},
	})
	if err != nil {
		return fail(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	saved, err := srv.Run(ctx)
	if err != nil {
		return fail(err)
	}
	fmt.Printf("\nSaved the draft: %s\nA Terraform plan from it: dmzd-webbs terraform %s\n", saved.Path, saved.Path)
	return 0
}
