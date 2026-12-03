// SPDX-License-Identifier: GPL-2.0-only

// Command dmzd-witness is the lease witness of a shared-WAN HA pair (R-SW-29, Q-LEASE-7): a small UDP service that grants the single-ip lease to one node
// at a time with a monotonically increasing epoch. It serves one pair (Q-LEASE-5), keyed with the pair's witness key (ha-lease contract 9.7).
//
//	dmzd-witness serve --pair <vrid> [--listen [::]:7947] [--key-file F]... [--state F] [--peers F] [--status-file F] [--intent-file F] [--pidfile F]
//	dmzd-witness status [--status-file F] [--state F]
//	dmzd-witness stop [--maintenance [--back 30m]]
//	dmzd-witness probe --addr <host:port> --pair <vrid> [--node <name>] [--key-file F]
//	dmzd-witness keygen [--key-file F]
//	dmzd-witness watch [--listen addr] --pair <vrid> [--probe host:port] [--count N] [--timeout 60s] [--key-file F]
//
// It is one static binary for a server, a VM or a small embedded box (docs/admin/WITNESS.md "Witness platforms"): the standard library only, every path is a flag
// with an environment fallback (DMZD_WITNESS_STATE, _PEERS, _STATUS, _INTENT, _KEY, _LISTEN, _PAIR), it needs no systemd, no dmzd layout and no real-time clock (durations
// run on the monotonic clock; the wall clock is read only for the freshness of a frame), and SIGTERM (also as PID 1, or under a busybox or OpenWrt init) sends the notice.
package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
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

// The defaults of every path; each has a flag and an environment variable. The state is persistent (a few writes a year), the status and the intent are on tmpfs.
const (
	defaultKey    = "/etc/dmz/ha/witness.key"
	defaultState  = "/var/lib/dmzd-witness/state.json"
	defaultPeers  = "/var/lib/dmzd-witness/peers.json"
	defaultStatus = "/run/dmzd-witness/status.json"
	defaultIntent = "/run/dmzd-witness/intent.json"
	defaultUnit   = "dmzd-witness"
)

func env(name, def string) string {
	if v, ok := os.LookupEnv(name); ok {
		return v
	}
	return def
}

func completion() *clicomplete.Node {
	opts := func(names ...string) []clicomplete.Opt {
		var o []clicomplete.Opt
		for _, n := range names {
			o = append(o, clicomplete.Opt{Names: []string{n}})
		}
		return o
	}
	return &clicomplete.Node{Opts: opts("--version"), Subs: []*clicomplete.Node{
		{Name: "serve", Opts: opts("--pair", "--listen", "--key-file", "--state", "--peers", "--status-file", "--intent-file", "--pidfile", "--name", "--startup", "--confirmations", "--lease-ms", "--guard-ms")},
		{Name: "status", Opts: opts("--status-file", "--state")},
		{Name: "stop", Opts: opts("--maintenance", "--back", "--intent-file", "--pidfile")},
		{Name: "probe", Opts: opts("--addr", "--pair", "--node", "--key-file")},
		{Name: "keygen", Opts: opts("--key-file")},
		{Name: "watch", Opts: opts("--listen", "--pair", "--probe", "--node", "--count", "--timeout", "--key-file")},
		{Name: "completion", ArgVals: []string{"bash"}},
	}}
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
		fmt.Fprintln(errw, "usage: dmzd-witness serve --pair <vrid> [--listen addr] [--key-file file]... [--state file] | status | stop [--maintenance [--back 30m]] | probe --addr host:port --pair <vrid> | keygen | watch | --version")
		return 2
	}
	switch args[0] {
	case "--version":
		fmt.Fprintf(out, "dmzd-witness %s\n", version.Version)
		return 0
	case "serve":
		return serve(args[1:], errw)
	case "status":
		return status(args[1:], out, errw)
	case "stop":
		return stop(args[1:], out, errw)
	case "probe":
		return probe(args[1:], out, errw)
	case "keygen":
		return keygen(args[1:], out, errw)
	case "watch":
		return watch(args[1:], out, errw)
	}
	fmt.Fprintf(errw, "dmzd-witness: unknown command %q\n", args[0])
	return 2
}

// keyList is a repeatable --key-file: the first signs, any accepted (two while a key is rotated, contract 9.7).
type keyList []string

func (k *keyList) String() string     { return strings.Join(*k, ",") }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func readKeys(paths []string) ([][]byte, error) {
	if len(paths) == 0 {
		paths = []string{env("DMZD_WITNESS_KEY", defaultKey)}
	}
	var keys [][]byte
	for _, p := range paths {
		k, err := secretfiles.Read(p, secretfiles.Policy{}) // R-SEC-16: no symlink, no group or other bits
		if err != nil {
			return nil, err
		}
		keys = append(keys, k)
	}
	return keys, nil
}

func serve(args []string, errw io.Writer) int {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errw)
	pair := fs.String("pair", env("DMZD_WITNESS_PAIR", ""), "the vrid of the one pair this witness serves (required)")
	listen := fs.String("listen", env("DMZD_WITNESS_LISTEN", fmt.Sprintf("[::]:%d", witness.DefaultPort)), "UDP address to listen on")
	var keyFiles keyList
	fs.Var(&keyFiles, "key-file", "the pair's witness key; give it twice (current and next) while a key is rotated")
	statePath := fs.String("state", env("DMZD_WITNESS_STATE", defaultState), "state file (holder and epoch; written only when they change); empty keeps none: every start then adopts")
	peersPath := fs.String("peers", env("DMZD_WITNESS_PEERS", defaultPeers), "the nodes' addresses for the notice and the hello (written only when an address changes); empty keeps none")
	statusPath := fs.String("status-file", env("DMZD_WITNESS_STATUS", defaultStatus), "live status for `status` (put it on tmpfs); empty writes none")
	intentPath := fs.String("intent-file", env("DMZD_WITNESS_INTENT", defaultIntent), "where `stop --maintenance` leaves its intent (tmpfs)")
	pidfile := fs.String("pidfile", env("DMZD_WITNESS_PIDFILE", ""), "write the process id here (for `stop` on a box without systemd)")
	name, _ := os.Hostname()
	nm := fs.String("name", name, "this witness's name in its answers")
	leaseMS := fs.Int("lease-ms", int(lease.DefaultL/time.Millisecond), "lease L in milliseconds (must equal the nodes')")
	guardMS := fs.Int("guard-ms", int(lease.DefaultG/time.Millisecond), "guard G in milliseconds")
	startup := fs.Duration("startup", 30*time.Second, "startup time S before the witness grants anything new (0 and --confirmations 0: none)")
	confirmations := fs.Int("confirmations", 2, "signed requests X it needs from each node it has heard from, to leave startup")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	keys, err := readKeys(keyFiles)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	s, err := witness.NewServerConfig(witness.Config{Pair: *pair, Name: *nm, Keys: keys, StatePath: *statePath, PeersPath: *peersPath, StatusPath: *statusPath,
		IntentPath: *intentPath, L: time.Duration(*leaseMS) * time.Millisecond, G: time.Duration(*guardMS) * time.Millisecond,
		Startup: lease.Startup{S: *startup, X: *confirmations}})
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	if *pidfile != "" {
		if err := os.WriteFile(*pidfile, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o644); err != nil {
			fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
			return 1
		}
		defer os.Remove(*pidfile)
	}
	ctx, stopSig := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()
	st := s.State()
	mode, cause := s.Mode()
	s.Logf("serving pair %s on %s (L %d ms, G %d ms, startup %v and %d confirmations), mode %s %s, holder %q, epoch %d, %d key(s)", *pair, pc.LocalAddr(), *leaseMS, *guardMS, *startup, *confirmations, mode, cause, st.Holder, st.Epoch, len(keys))
	if err := s.Serve(ctx, pc); err != nil && !errors.Is(err, net.ErrClosed) {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	return 0
}

// status prints the live status (the mode, what is left of startup, the confirmations, the holder, the epoch), from the status file the running witness keeps. With no
// running witness it prints what the state file says and `"mode": "not running"`.
func status(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errw)
	statusPath := fs.String("status-file", env("DMZD_WITNESS_STATUS", defaultStatus), "the status file of the running witness")
	statePath := fs.String("state", env("DMZD_WITNESS_STATE", defaultState), "state file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if b, err := os.ReadFile(*statusPath); err == nil && json.Valid(b) {
		var m map[string]any
		_ = json.Unmarshal(b, &m)
		m["version"], m["state_file"] = version.Version, *statePath
		b, _ = json.MarshalIndent(m, "", "  ")
		fmt.Fprintln(out, string(b))
		return 0
	}
	st, err := lease.LoadState(*statePath)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(map[string]any{"mode": "not running", "pair": st.Pair, "holder": st.Holder, "epoch": st.Epoch, "state_file": *statePath, "version": version.Version}, "", "  ")
	fmt.Fprintln(out, strings.TrimSpace(string(b)))
	return 0
}

// The ways a running witness is stopped; the tests replace them.
var (
	runSystemctl = func(unit string) error { return exec.Command("systemctl", "stop", unit).Run() }
	signalPid    = func(pid int) error { return syscall.Kill(pid, syscall.SIGTERM) }
)

// stop stops the running witness the way the notice wants it (contract 9.13): with --maintenance it leaves the intent file first, so the nodes hear `shutdown-planned`
// and how long to expect; then it stops the unit (`systemctl stop dmzd-witness`) or, with --pidfile, sends SIGTERM to that process (a box without systemd).
func stop(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(errw)
	maint := fs.Bool("maintenance", false, "announce a planned stop: the nodes get cause shutdown-planned")
	back := fs.Duration("back", 0, "with --maintenance: how long the operator expects the witness to be away (0: unknown)")
	intentPath := fs.String("intent-file", env("DMZD_WITNESS_INTENT", defaultIntent), "where the running witness reads the intent")
	pidfile := fs.String("pidfile", env("DMZD_WITNESS_PIDFILE", ""), "signal the process in this pidfile instead of stopping the systemd unit")
	unit := fs.String("unit", env("DMZD_WITNESS_UNIT", defaultUnit), "the systemd unit to stop")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *back != 0 && !*maint {
		fmt.Fprintln(errw, "dmzd-witness: --back only goes with --maintenance")
		return 2
	}
	if *maint {
		if err := witness.WriteIntent(*intentPath, witness.Intent{Why: "maintenance", BackMS: back.Milliseconds()}); err != nil {
			fmt.Fprintf(errw, "dmzd-witness: cannot leave the intent: %v\n", err)
			return 1
		}
	}
	var err error
	if *pidfile != "" {
		var b []byte
		if b, err = os.ReadFile(*pidfile); err == nil {
			var pid int
			if pid, err = strconv.Atoi(strings.TrimSpace(string(b))); err == nil {
				err = signalPid(pid)
			}
		}
	} else {
		err = runSystemctl(*unit)
	}
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: stop: %v\n", err)
		return 1
	}
	if *maint {
		fmt.Fprintf(out, "the witness was told to stop for maintenance (back in %v); the nodes are told shutdown-planned\n", *back)
	} else {
		fmt.Fprintln(out, "the witness was told to stop")
	}
	return 0
}

// probe sends one signed probe to a running witness and prints its answer as JSON (exit 0), or says it did not answer (exit 1). A probe changes nothing on the
// witness: it is how an admin, `dmzctl doctor` later and the rig see that a node reaches the witness with the pair's key. Only the probe op exists here, never acquire.
func probe(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("probe", flag.ContinueOnError)
	fs.SetOutput(errw)
	addr := fs.String("addr", "", "host:port of the witness (required)")
	pair := fs.String("pair", env("DMZD_WITNESS_PAIR", ""), "the pair's vrid (required)")
	var keyFiles keyList
	fs.Var(&keyFiles, "key-file", "the pair's witness key")
	hn, _ := os.Hostname()
	node := fs.String("node", hn, "the node name the probe is sent as")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *addr == "" || *pair == "" {
		fmt.Fprintln(errw, "dmzd-witness: probe needs --addr and --pair")
		return 2
	}
	keys, err := readKeys(keyFiles)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	c := witness.NewClient(*addr, keys[0], *node, *pair)
	c.Timeout = time.Second
	rep, err := c.Request(lease.OpProbe, 0)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	b, _ := json.MarshalIndent(map[string]any{"kind": rep.Kind, "mode": rep.Mode, "cause": rep.Cause, "holder": rep.Holder, "epoch": rep.Epoch, "state_lost": rep.StateLost,
		"start_left_ms": rep.StartLeft.Milliseconds(), "left_ms": rep.Left.Milliseconds(), "lease_ms": rep.L.Milliseconds(), "boot": rep.Boot}, "", "  ")
	fmt.Fprintln(out, string(b))
	return 0
}

// keygen makes the witness key (contract 9.7): 48 random bytes in base64, mode 0600, never over an existing file. The same file goes to both nodes (`ha.witness_lease.key_file`)
// and to the witness; a node pair made by bootstrap has it already.
func keygen(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(errw)
	path := fs.String("key-file", env("DMZD_WITNESS_KEY", defaultKey), "where to write the key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	if err := os.MkdirAll(dirOf(*path), 0o700); err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	f, err := os.OpenFile(*path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v (a key is never overwritten)\n", err)
		return 1
	}
	_, werr := f.WriteString(base64.StdEncoding.EncodeToString(b) + "\n")
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", werr)
		return 1
	}
	fmt.Fprintf(out, "wrote %s (mode 0600): copy it to both nodes and keep it secret\n", *path)
	return 0
}

func dirOf(p string) string {
	if i := strings.LastIndex(p, "/"); i > 0 {
		return p[:i]
	}
	return "."
}

// watch is the node's side of the notice and the hello (contract 9.13) as a command: it listens where the witness sends them, checks each datagram with the node's own freshness
// rule (witness.CheckNotice) and prints one JSON line per datagram, "verdict": "ok" or "refused" with the reason. With --probe it first asks the witness once, to learn the boot
// and sequence a notice has to name. It exits 0 after --count verified frames, 1 when --timeout runs out. The guard does the same inside (slice c2); this is for tests and rigs.
func watch(args []string, out, errw io.Writer) int {
	fs := flag.NewFlagSet("watch", flag.ContinueOnError)
	fs.SetOutput(errw)
	listen := fs.String("listen", env("DMZD_WITNESS_LISTEN", fmt.Sprintf("[::]:%d", witness.DefaultPort)), "UDP address the witness's notice and hello arrive on")
	pair := fs.String("pair", env("DMZD_WITNESS_PAIR", ""), "the pair's vrid (required)")
	var keyFiles keyList
	fs.Var(&keyFiles, "key-file", "the pair's witness key")
	probeAddr := fs.String("probe", "", "host:port of the witness: probe it first to learn the boot and sequence a notice must name")
	hn, _ := os.Hostname()
	node := fs.String("node", hn, "the node name for the probe")
	count := fs.Int("count", 1, "exit after this many verified frames")
	timeout := fs.Duration("timeout", time.Minute, "give up after this long")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *pair == "" {
		fmt.Fprintln(errw, "dmzd-witness: watch needs --pair")
		return 2
	}
	keys, err := readKeys(keyFiles)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	pc, err := net.ListenPacket("udp", *listen)
	if err != nil {
		fmt.Fprintf(errw, "dmzd-witness: %v\n", err)
		return 1
	}
	defer pc.Close()
	var last witness.Last
	if *probeAddr != "" {
		c := witness.NewClient(*probeAddr, keys[0], *node, *pair)
		c.Timeout = 3 * time.Second
		// a loaded machine (CI with -race) can miss a second: three tries of three seconds before giving up (runs 1134 and 1150, TestWatch_RSW29)
		var rep witness.Reply
		var err error
		for try := 0; try < 3; try++ {
			if rep, err = c.Request(lease.OpProbe, 0); err == nil {
				break
			}
		}
		if err != nil {
			fmt.Fprintf(errw, "dmzd-witness: probe: %v\n", err)
			return 1
		}
		last = witness.Last{Boot: rep.Boot, Seq: rep.Seq, Seen: true}
	}
	deadline := time.Now().Add(*timeout)
	buf := make([]byte, witness.MaxFrame+1)
	ok := 0
	for ok < *count {
		_ = pc.SetReadDeadline(deadline)
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			fmt.Fprintf(errw, "dmzd-witness: %d of %d frames before the timeout\n", ok, *count)
			return 1
		}
		f, cerr := witness.CheckNotice(keys, *pair, buf[:n], time.Now(), last)
		line := map[string]any{}
		if cerr != nil {
			line["verdict"], line["why"] = "refused", cerr.Error()
		} else {
			ok++
			if f.Kind == witness.KindNotice {
				last.Seq = f.Seq
			}
			line = map[string]any{"verdict": "ok", "kind": f.Kind, "mode": f.Mode, "cause": f.Cause, "boot": f.Boot, "seq": f.Seq, "back_ms": f.BackMS,
				"start_left_ms": f.Start, "holder": f.Holder, "epoch": f.Epoch, "wit": f.Wit}
		}
		b, _ := json.Marshal(line)
		fmt.Fprintln(out, string(b))
	}
	return 0
}
