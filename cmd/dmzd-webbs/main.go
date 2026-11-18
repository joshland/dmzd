// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-webbs is the web bootstrap (Q-API-2): a browser form on the firewall box for the first gateway.yml. It is a separate
// program, side-loaded next to dmzd; it changes no part of the core.
//
//	dmzd-webbs [--listen 127.0.0.1:8444] [--out DIR]   run as a regular user; prints a one-time code
//	sudo dmzd-webbs install FILE [--replace]           install a validated draft as /etc/dmz/gateway.yml
package main

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/version"
	"git.ashbyte.com/Firewallers/dmzd/internal/webbs"
)

func main() {
	banner.Main("dmzd-webbs")
	if len(os.Args) > 1 && os.Args[1] == "--version" {
		fmt.Printf("dmzd-webbs %s\n", version.Version)
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "install" {
		os.Exit(install(os.Args[2:]))
	}
	os.Exit(serve(os.Args[1:]))
}

func serve(args []string) int {
	fs := flag.NewFlagSet("dmzd-webbs", flag.ExitOnError)
	listen := fs.String("listen", "", "address to listen on; without it the console asks (loopback is the first choice)")
	network := fs.Bool("network", false, "allow a network address in --listen (an interface, or 0.0.0.0 for all of them)")
	out := fs.String("out", ".", "folder the draft gateway.yml is written to")
	pairOn := fs.String("pair", "", "interfaces to look for the other node of a pair on, comma separated (the interface chosen at the menu is used without it)")
	var nodes []string
	fs.Func("node", "a peer to pair with, as an address, host name or ADDR:PORT (repeat it for several; this machine's own address is ignored, so every node can be given the same list)", func(v string) error {
		nodes = append(nodes, v)
		return nil
	})
	_ = fs.Parse(args)
	if os.Geteuid() == 0 {
		fmt.Fprintln(os.Stderr, "dmzd-webbs: run it as a regular user; the install step asks for sudo itself")
		return 1
	}
	state, err := stateDir()
	if err != nil {
		return fail(err)
	}
	addr := *listen
	netOK := *network
	var pairIfaces []string
	for _, n := range strings.Split(*pairOn, ",") {
		if n = strings.TrimSpace(n); n != "" {
			pairIfaces = append(pairIfaces, n)
		}
	}
	in := bufio.NewReader(os.Stdin)
	if addr == "" {
		choice, err := webbs.Choose(in, os.Stdout, consoleChoices())
		if err != nil {
			return fail(err)
		}
		addr, netOK = choice.Addr, choice.Network
		pairIfaces = append(pairIfaces, choice.Ifaces...)
		if choice.Network {
			fmt.Printf("listening on a network address: anyone who can reach %s can try the one-time code\n", addr)
		}
	}
	var srv *webbs.Server
	srv, err = webbs.New(webbs.Options{
		Listen:     addr,
		Network:    netOK,
		OutDir:     *out,
		StateDir:   state,
		PairIfaces: pairIfaces,
		PairNodes:  nodes,
		PairUp: func(code string) { // R-WEB-25: the interface was fixed while the program ran
			fmt.Printf("pairing is now offered. Pairing code (for the other node): %s\n  to set up a pair from this console, type: pair   (or use Find peer in the browser)\n", code)
		},
		Ready: func(fp string) {
			fmt.Printf("dmzd-webbs is listening on https://%s/\n", addr)
			if !netOK {
				fmt.Printf("  reach it from your workstation:  ssh -L 8444:%s <this box>\n", addr)
			}
			fmt.Printf("  certificate SHA-256:             %s\n", fp)
			fmt.Printf("  one-time code:                   %s\n", srv.Code())
			fmt.Println("  the browser will warn about the certificate: compare its fingerprint with the one above.")
			if p := srv.Pairing(); p != nil {
				for _, n := range p.Nodes() {
					fmt.Printf("  named peer (--node):             %s\n", n.Addr)
				}
				for _, bad := range p.NodeProblems() {
					fmt.Printf("  --node:                          %s\n", bad)
				}
				if err := srv.PairError(); err != nil {
					fmt.Printf("  pairing:                         not offered (%v)\n", err)
					fmt.Println("  dmzd-webbs tries again every few seconds: fix it in another terminal (not Ctrl-Z) and this console says when pairing starts")
				} else {
					fmt.Printf("  pairing code (for the other node): %s\n", p.Code())
					fmt.Println("  to set up a pair from this console, type: pair   (or use Find peer in the browser)")
				}
			} else {
				fmt.Println("  pairing: off (choose a network interface at the menu, or give --pair IFACE, to look for the other node)")
			}
		},
	})
	if err != nil {
		return fail(err)
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	// one reader of the console for the whole run: the pairing dialog and the install question both take their answers from it
	lines := make(chan string)
	go func() {
		defer close(lines)
		for {
			l, err := in.ReadString('\n')
			if l == "" && err != nil {
				return
			}
			lines <- strings.TrimRight(l, "\r\n")
		}
	}()
	ask := func(prompt string) (string, bool) {
		fmt.Print(prompt)
		l, ok := <-lines
		return l, ok
	}
	watchCtx, stopWatch := context.WithCancel(ctx)
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		for {
			select {
			case <-watchCtx.Done():
				return
			case l, ok := <-lines:
				if !ok {
					return
				}
				if p := srv.Pairing(); p != nil && strings.EqualFold(strings.TrimSpace(l), "pair") && srv.PairError() == nil {
					p.ConsolePair(watchCtx, ask, os.Stdout)
				}
			}
		}
	}()
	saved, err := srv.Run(ctx)
	stopWatch()
	<-watched
	if err != nil {
		return fail(err)
	}
	if saved.By != "" {
		fmt.Printf("\nSaved the draft sent by %s (paired): %s\n", saved.By, saved.Path)
	} else {
		fmt.Printf("\nSaved the draft: %s\n", saved.Path)
	}
	return offerInstall(saved.Path, ask)
}

// stateDir is the regular user's config folder (the certificate and key), mode 0700.
func stateDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "dmz-webbs"), nil
}

// consoleChoices is the listen menu of this box: the interfaces and their IPv4 addresses, read from the kernel.
func consoleChoices() []webbs.Choice {
	nics, _ := webbs.ListNICs("/sys/class/net")
	return webbs.ListChoices("8444", nics, webbs.IPv4Addrs)
}

func offerInstall(path string, ask func(string) (string, bool)) int {
	if !yes(ask, fmt.Sprintf("Install it as %s now? [y/N] ", webbs.Target)) {
		fmt.Printf("Not installed. Later: sudo dmzd-webbs install %s\n", path)
		return 0
	}
	replace := false
	if _, err := os.Stat(webbs.Target); err == nil {
		replace = yes(ask, fmt.Sprintf("%s exists. Replace it (the old file is kept in %s)? [y/N] ", webbs.Target, webbs.BackupDir))
		if !replace {
			fmt.Println("Not installed.")
			return 0
		}
	}
	args := []string{"install", path}
	if replace {
		args = append(args, "--replace")
	}
	self, err := os.Executable()
	if err != nil {
		return fail(err)
	}
	cmd := exec.Command("sudo", append([]string{"--", self}, args...)...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		return fail(fmt.Errorf("sudo install: %w", err))
	}
	fmt.Println("Installed. Next: dmzctl validate, then dmzctl bootstrap (docs/QUICKSTART.md).")
	return 0
}

func yes(ask func(string) (string, bool), prompt string) bool {
	line, _ := ask(prompt)
	return strings.EqualFold(strings.TrimSpace(line), "y") || strings.EqualFold(strings.TrimSpace(line), "yes")
}

// install runs as root: it copies a validated draft to /etc/dmz/gateway.yml.
func install(args []string) int {
	fs := flag.NewFlagSet("dmzd-webbs install", flag.ExitOnError)
	replace := fs.Bool("replace", false, "replace an existing gateway.yml (the old file is kept)")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: dmzd-webbs install FILE [--replace]")
		return 2
	}
	if os.Geteuid() != 0 {
		fmt.Fprintln(os.Stderr, "dmzd-webbs install: needs root; run: sudo dmzd-webbs install "+fs.Arg(0))
		return 1
	}
	if err := webbs.Install(fs.Arg(0), webbs.Target, webbs.BackupDir, *replace, time.Now()); err != nil {
		return fail(err)
	}
	fmt.Printf("installed %s\n", webbs.Target)
	return 0
}

func fail(err error) int {
	fmt.Fprintf(os.Stderr, "dmzd-webbs: %v\n", err)
	return 1
}
