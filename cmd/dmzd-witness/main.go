// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-witness is the lease witness of a shared-WAN HA pair (R-SW-29, Q-LEASE-7): a small UDP service that grants the single-ip lease to one node
// at a time with a monotonically increasing epoch. It serves one pair (Q-LEASE-5), keyed with the pair's sync key.
//
//	dmzd-witness serve --pair <vrid> [--listen [::]:7947] [--key-file /etc/dmz/ha/sync.key] [--state /var/lib/dmzd-witness/state.json] [--name <name>]
//	dmzd-witness status [--state <file>]
//	dmzd-witness probe --addr <host:port> --pair <vrid> [--node <name>] [--key-file <file>]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/banner"
	"git.ashbyte.com/Firewallers/dmzd/internal/clicomplete"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

const (
	defaultKey   = "/etc/dmz/ha/sync.key"
	defaultState = "/var/lib/dmzd-witness/state.json"
)

func completion() *clicomplete.Node {
	serve := &clicomplete.Node{Name: "serve", Opts: []clicomplete.Opt{{Names: []string{"--pair"}}, {Names: []string{"--listen"}}, {Names: []string{"--key-file"}}, {Names: []string{"--state"}}, {Names: []string{"--name"}}, {Names: []string{"--lease-ms"}}, {Names: []string{"--guard-ms"}}}}
	probe := &clicomplete.Node{Name: "probe", Opts: []clicomplete.Opt{{Names: []string{"--addr"}}, {Names: []string{"--pair"}}, {Names: []string{"--node"}}, {Names: []string{"--key-file"}}}}
	status := &clicomplete.Node{Name: "status", Opts: []clicomplete.Opt{{Names: []string{"--state"}}}}
	return &clicomplete.Node{Opts: []clicomplete.Opt{{Names: []string{"--version"}}}, Subs: []*clicomplete.Node{serve, status, probe, {Name: "completion", ArgVals: []string{"bash"}}}}
}

func main() {
	banner.Main("dmzd-witness")
	if clicomplete.Handle("dmzd-witness", completion(), os.Args[1:], os.Stdout) { // R-CLI-69
		return
	}
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, out, errw io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errw, "usage: dmzd-witness serve --pair <vrid> [--listen addr] [--key-file file] [--state file] | status [--state file] | probe --addr host:port --pair <vrid> | --version")
		return 2
	}
	switch args[0] {
	case "--version":
		fmt.Fprintf(out, "dmzd-witness %s\n", version.Version)
		return 0
	case "serve":
		return serve(args[1:], errw)
	case "probe":
		return probe(args[1:], out, errw)
	case "status":
		return status(args[1:], out, errw)
	}
	fmt.Fprintf(errw, "dmzd-witness: unknown command %q\n", args[0])
	return 2
}

func serve(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errw)
	pair := fs.String("pair", "", "the vrid of the one pair this witness serves (required)")
	listen := fs.String("listen", fmt.Sprintf("[::]:%d", witness.DefaultPort), "UDP address to listen on")
	keyFile := fs.String("key-file", defaultKey, "the pair's sync key")
	statePath := fs.String("state", defaultState, "state file (holder and epoch)")
	name, _ := os.Hostname()
	nm := fs.String("name", name, "this witness's name in its answers")
	leaseMS := fs.Int("lease-ms", int(lease.DefaultL/time.Millisecond), "lease L in milliseconds (must equal the nodes')")
	guardMS := fs.Int("guard-ms", int(lease.DefaultG/time.Millisecond), "guard G in milliseconds")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	key, err := secretfiles.Read(*keyFile, secretfiles.Policy{}) // R-SEC-16: no symlink, no group or other bits
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	s, err := witness.NewServer(*pair, *nm, key, *statePath, time.Duration(*leaseMS)*time.Millisecond, time.Duration(*guardMS)*time.Millisecond)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	st := s.State()
	s.Logf("serving pair %s on %s (L %d ms, G %d ms), holder %q, epoch %d", *pair, pc.LocalAddr(), *leaseMS, *guardMS, st.Holder, st.Epoch)
	if err := s.Serve(ctx, pc); err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	return 0
}

// status prints the saved state (the holder and the epoch the witness last granted), as JSON. It reads the file only: the running server's counters are in its journal.
func status(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errw)
	statePath := fs.String("state", defaultState, "state file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	st, err := lease.LoadState(*statePath)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(map[string]any{"pair": st.Pair, "holder": st.Holder, "epoch": st.Epoch, "state_file": *statePath, "version": version.Version}, "", "  ")
	fmt.Fprintln(out, strings.TrimSpace(string(b)))
	return 0
}

// probe sends one signed probe to a running witness and prints its answer as JSON (exit 0), or says it did not answer (exit 1). A probe changes nothing on the
// witness: it is how an admin, `dmzctl doctor` later and the rig see that a node reaches the witness with the pair's key. Only the probe op exists here, never acquire.
func probe(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(errw)
	addr := fs.String("addr", "", "host:port of the witness (required)")
	pair := fs.String("pair", "", "the pair's vrid (required)")
	keyFile := fs.String("key-file", defaultKey, "the pair's sync key")
	hn, _ := os.Hostname()
	node := fs.String("node", hn, "the node name the probe is sent as")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *addr == "" || *pair == "" {
		fmt.Fprintln(errw, "dmzd-witness: probe needs --addr and --pair")
		return 2
	}
	key, err := secretfiles.Read(*keyFile, secretfiles.Policy{})
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	c := witness.NewClient(*addr, key, *node, *pair)
	c.Timeout = time.Second
	rep, err := c.Request(lease.OpProbe, 0)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(map[string]any{"kind": rep.Kind, "holder": rep.Holder, "epoch": rep.Epoch, "left_ms": rep.Left.Milliseconds(), "lease_ms": rep.L.Milliseconds()}, "", "  ")
	fmt.Fprintln(out, string(b))
	return 0
}
