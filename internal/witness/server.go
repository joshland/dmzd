// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"sort"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
)

// maxNodes bounds the replay and peers tables: one pair has two nodes, a holder of the key could otherwise grow them without end.
const maxNodes = 8

// Notice timing (contract 9.13): three tries 100 ms apart; the whole stop is bounded at about 3 s by the caller's patience, the tries take 200 ms.
const (
	noticeTries = 3
	noticeGap   = 100 * time.Millisecond
	statusEvery = 5 * time.Second
)

// clockRejectsToFault is how many authenticated frames dropped for their timestamp within clockFaultWindow make an established witness faulted (cause clock): its own
// clock jumped or is not accepted by the nodes (contract 9.1).
const (
	clockRejectsToFault = 3
	clockFaultWindow    = 30 * time.Second
)

// Config is what a witness needs. Every path is a setting with a default in cmd/dmzd-witness; an empty path switches that file off (an empty StatePath keeps no state:
// every start is a lost-state start and adopts, contract 9.15).
type Config struct {
	Pair, Name string
	Keys       [][]byte // the accepted keys: the first signs what the witness sends first; a node's own key signs its answers (a rotation, contract 9.7)
	StatePath  string   // {pair, holder, epoch}: written only when the holder or the epoch changes
	PeersPath  string   // node addresses for the notice and the hello: written only when an address changes
	StatusPath string   // live status for `dmzd-witness status`: on tmpfs
	IntentPath string   // `dmzd-witness stop --maintenance` leaves its intent here (tmpfs)
	L, G       time.Duration
	Startup    lease.Startup
}

// Server answers the lease requests of one pair (Q-LEASE-5: one witness serves one pair). Handle is the whole protocol on bytes; Serve is the socket.
type Server struct {
	cfg Config

	// Now is the wall clock (epoch seconds for the frame timestamp window and the frames' own timestamps); Mono is the monotonic offset the grant table runs on
	// (R-SW-25). The wall clock is never used for a duration.
	Now  func() time.Time
	Mono func() time.Duration
	Logf func(format string, args ...any)
	// NodePort is the UDP port the nodes listen on for the notice and the hello (default DefaultPort); the tests set it.
	NodePort int

	mu       sync.Mutex
	w        *lease.Witness
	boot     uint64
	seq      uint64
	replay   map[string]peerState
	peers    map[string]peerInfo
	stats    Stats
	rejects  []time.Duration
	started  time.Time
	stopping bool

	peersDirty chan struct{} // set while Serve runs: ask its writer to save the peers file
	writeFile  func(path string, b []byte) error
}

type peerState struct {
	boot, seq uint64
	ts        int64
}

type peerInfo struct {
	Addr netip.Addr
	key  int // the index of the key this node's last request verified with
}

// Stats counts what the server saw; it is what `dmzd-witness status` and a metrics page show.
type Stats struct {
	Served     uint64
	Granted    uint64
	Refused    uint64
	Dropped    uint64 // bad MAC, wrong pair, replay, malformed
	SaveErrors uint64
}

// NewServer is NewServerConfig for the tests and for a witness with one key and no startup phase.
func NewServer(pair, name string, key []byte, statePath string, l, g time.Duration) (*Server, error) {
	return NewServerConfig(Config{Pair: pair, Name: name, Keys: [][]byte{key}, StatePath: statePath, L: l, G: g})
}

// NewServerConfig loads the state file and the peers file and starts the grant table at monotonic offset 0. A state file that does not parse does not stop the
// witness (a restart loop would only tell the nodes less): it starts faulted with cause state-corrupt, up and answering, until an admin removes the file and restarts it.
func NewServerConfig(c Config) (*Server, error) {
	if c.Pair == "" {
		return nil, errors.New("a witness serves one pair: --pair is required (Q-LEASE-5)")
	}
	if len(c.Keys) == 0 {
		return nil, errors.New("a witness needs a key")
	}
	for _, k := range c.Keys {
		if len(k) < ha.MinKey {
			return nil, fmt.Errorf("a key is shorter than %d bytes", ha.MinKey)
		}
	}
	var st lease.State
	corrupt := false
	if c.StatePath != "" {
		var err error
		if st, err = lease.LoadState(c.StatePath); err != nil {
			st, corrupt = lease.State{}, true
		}
		if st.Pair != "" && st.Pair != c.Pair {
			return nil, fmt.Errorf("%s belongs to pair %q, not %q", c.StatePath, st.Pair, c.Pair)
		}
	}
	now := time.Now()
	s := &Server{cfg: c, NodePort: DefaultPort, Now: time.Now, Logf: log.Printf, replay: map[string]peerState{}, peers: map[string]peerInfo{}, started: now, writeFile: lease.WriteFileAtomic}
	s.Mono = func() time.Duration { return time.Since(now) } // time.Since uses the monotonic reading: a step of the wall clock does not move it
	s.w = lease.NewWitness(c.L, c.G, st, 0)
	s.w.SetStartup(c.Startup)
	if corrupt {
		s.w.Fault(lease.CauseStateCorrupt)
	}
	s.boot = uint64(now.UnixNano())
	for n, a := range loadPeers(c.PeersPath) {
		s.peers[n] = peerInfo{Addr: a}
	}
	return s, nil
}

func loadPeers(path string) map[string]netip.Addr {
	out := map[string]netip.Addr{}
	if path == "" {
		return out
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	var m map[string]string
	if json.Unmarshal(b, &m) != nil {
		return out
	}
	for n, a := range m {
		if ad, err := netip.ParseAddr(a); err == nil && len(out) < maxNodes && n != "" && len(n) <= MaxNode {
			out[n] = ad
		}
	}
	return out
}

// savePeers saves the addresses now, or, while Serve runs, asks its writer to: the write syncs the disk, and no answer may wait for that (report-145; a lease is 1 s).
// The caller holds mu.
func (s *Server) savePeers() {
	if s.cfg.PeersPath == "" {
		return
	}
	if s.peersDirty != nil {
		select {
		case s.peersDirty <- struct{}{}:
		default: // a write is already asked for, and it reads the table when it starts
		}
		return
	}
	s.writePeers(s.peersJSON())
}

// peersJSON is the peers file's content. The caller holds mu.
func (s *Server) peersJSON() []byte {
	m := map[string]string{}
	for n, p := range s.peers {
		if p.Addr.IsValid() {
			m[n] = p.Addr.String()
		}
	}
	b, _ := json.MarshalIndent(m, "", "  ")
	return append(b, '\n')
}

func (s *Server) writePeers(b []byte) {
	if err := s.writeFile(s.cfg.PeersPath, b); err != nil && s.Logf != nil {
		s.Logf("cannot save %s: %v", s.cfg.PeersPath, err)
	}
}

// Stats returns a copy of the counters.
func (s *Server) Stats() Stats {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.stats
}

// State is the current holder and epoch.
func (s *Server) State() lease.State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.State(s.cfg.Pair)
}

// Mode is the witness's mode now, with its cause.
func (s *Server) Mode() (mode, cause string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	m, c, _ := s.w.Mode(s.Mono())
	return m, c
}

// StatusDoc is what `dmzd-witness status` prints and the status file holds.
type StatusDoc struct {
	Pair          string            `json:"pair"`
	Name          string            `json:"name"`
	Mode          string            `json:"mode"`
	Cause         string            `json:"cause,omitempty"`
	Boot          uint64            `json:"boot"`
	UptimeS       int64             `json:"uptime_s"`
	StartLeftMS   int64             `json:"start_left_ms,omitempty"`
	Confirmations map[string]int    `json:"confirmations"`
	Holder        string            `json:"holder"`
	Epoch         uint64            `json:"epoch"`
	StateLost     bool              `json:"state_lost,omitempty"`
	Peers         map[string]string `json:"peers"`
	Stats         Stats             `json:"stats"`
}

// Status is the live status (contract 9.1: the mode and, for startup, what is left).
func (s *Server) Status() StatusDoc {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.statusLocked()
}

func (s *Server) statusLocked() StatusDoc {
	mono := s.Mono()
	m, c, left := s.w.Mode(mono)
	st := s.w.State(s.cfg.Pair)
	peers := map[string]string{}
	for n, p := range s.peers {
		if p.Addr.IsValid() {
			peers[n] = p.Addr.String()
		}
	}
	return StatusDoc{Pair: s.cfg.Pair, Name: s.cfg.Name, Mode: m, Cause: c, Boot: s.boot, UptimeS: int64(mono / time.Second), StartLeftMS: left.Milliseconds(),
		Confirmations: s.w.Confirmations(), Holder: st.Holder, Epoch: st.Epoch, StateLost: s.w.StateLost(), Peers: peers, Stats: s.stats}
}

// WriteStatus writes the status file (tmpfs by default; never the card).
func (s *Server) WriteStatus() {
	if s.cfg.StatusPath == "" {
		return
	}
	s.mu.Lock()
	doc := s.statusLocked()
	s.mu.Unlock()
	b, _ := json.MarshalIndent(doc, "", "  ")
	if err := lease.WriteFileAtomic(s.cfg.StatusPath, append(b, '\n')); err != nil && s.Logf != nil {
		s.Logf("cannot write %s: %v", s.cfg.StatusPath, err)
	}
}

func (s *Server) drop(why string) ([]byte, bool) {
	s.stats.Dropped++
	if s.Logf != nil {
		s.Logf("dropped a datagram: %s", why)
	}
	return nil, false
}

// Handle is HandleFrom without a source address (the tests).
func (s *Server) Handle(b []byte) ([]byte, bool) { return s.HandleFrom(b, netip.Addr{}) }

// HandleFrom answers one datagram that came from src. It returns the answer to send and true, or false when the datagram is dropped (a forged, replayed, foreign-pair or
// malformed datagram gets no answer at all, so the witness reflects and amplifies nothing). The source address of a valid request is remembered for the notice and the hello.
func (s *Server) HandleFrom(b []byte, src netip.Addr) ([]byte, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ki, err := DecodeAny(s.cfg.Keys, b)
	if err != nil {
		return s.drop(err.Error())
	}
	if f.Kind != KindReq || f.Pair != s.cfg.Pair {
		return s.drop("not a request for pair " + s.cfg.Pair)
	}
	if f.Node == "" || len(f.Node) > MaxNode {
		return s.drop("bad node name")
	}
	now := s.Now()
	mono := s.Mono()
	if d := now.Unix() - f.TS; d > ha.ReplayWindow || d < -ha.ReplayWindow {
		s.clockRejected(mono)
		return s.drop("timestamp outside the replay window")
	}
	if s.w.Faulted() == lease.CauseClock {
		s.w.ClearFault() // a frame passed the window again
		s.rejects = nil
	}
	// replay: seq strictly increasing within a boot; a new boot only with a newer timestamp (the rule of internal/ha/ll)
	if p, ok := s.replay[f.Node]; ok {
		switch {
		case f.Boot == p.boot && f.Seq <= p.seq:
			return s.drop("replayed or reordered request from " + f.Node)
		case f.Boot != p.boot && f.TS <= p.ts:
			return s.drop("request of a new boot with an old timestamp from " + f.Node)
		}
	} else if len(s.replay) >= maxNodes {
		return s.drop("too many node names")
	}
	s.replay[f.Node] = peerState{boot: f.Boot, seq: f.Seq, ts: f.TS}
	s.learn(f.Node, src, ki)
	s.w.Confirm(f.Node)
	s.retryStateWrite()

	cp := *s.w // tentative: a change of holder or epoch is committed only when it is saved
	ans := cp.Handle(mono, f.Op, f.Node, f.Epoch)
	if ans.Changed && s.cfg.StatePath != "" {
		if err := lease.SaveState(s.cfg.StatePath, cp.State(s.cfg.Pair)); err != nil {
			s.stats.SaveErrors++
			if s.Logf != nil {
				s.Logf("cannot save %s: %v: faulted (state-write), refusing changes", s.cfg.StatePath, err)
			}
			s.w.Fault(lease.CauseStateWrite)
			ans = s.w.Handle(mono, f.Op, f.Node, f.Epoch)
		} else {
			*s.w = cp
		}
	} else {
		*s.w = cp
	}
	s.stats.Served++
	switch ans.Kind {
	case lease.KindGrant:
		s.stats.Granted++
		if ans.Changed && s.Logf != nil {
			s.Logf("lease granted to %s, epoch %d", ans.Holder, ans.Epoch)
		}
	case lease.KindRefuse:
		s.stats.Refused++
	}
	s.seq++
	out := Frame{Kind: ans.Kind, Node: f.Node, Wit: s.cfg.Name, Pair: s.cfg.Pair, Boot: s.boot, Seq: s.seq, RBoot: f.Boot, RSeq: f.Seq, TS: now.Unix(),
		Epoch: ans.Epoch, Holder: ans.Holder, LMS: s.w.L.Milliseconds(), LeftMS: ans.Left.Milliseconds(), Reason: ans.Reason,
		Mode: ans.Mode, Cause: ans.Cause, Lost: ans.StateLost, Start: ans.StartLeft.Milliseconds()}
	return Encode(s.cfg.Keys[ki], out), true
}

// clockRejected notes an authenticated frame dropped for its timestamp: the startup clock gate, and for an established witness a fault (cause clock) after
// clockRejectsToFault of them inside clockFaultWindow.
func (s *Server) clockRejected(mono time.Duration) {
	s.w.ClockRejected(mono)
	keep := s.rejects[:0]
	for _, t := range s.rejects {
		if mono-t < clockFaultWindow {
			keep = append(keep, t)
		}
	}
	s.rejects = append(keep, mono)
	if m, _, _ := s.w.Mode(mono); m == lease.ModeEstablished && len(s.rejects) >= clockRejectsToFault {
		s.w.Fault(lease.CauseClock)
		if s.Logf != nil {
			s.Logf("faulted (clock): %d authenticated frames outside the replay window", len(s.rejects))
		}
	}
}

// retryStateWrite tries to write the state again while the witness is faulted for a failed write; success ends the fault.
func (s *Server) retryStateWrite() {
	if s.w.Faulted() != lease.CauseStateWrite || s.cfg.StatePath == "" {
		return
	}
	if err := lease.SaveState(s.cfg.StatePath, s.w.State(s.cfg.Pair)); err == nil {
		s.w.ClearFault()
		if s.Logf != nil {
			s.Logf("state file writable again: faulted (state-write) cleared")
		}
	}
}

// learn remembers the source address of a valid request (at most maxNodes names) and saves the peers file only when an address changed.
func (s *Server) learn(node string, src netip.Addr, keyIdx int) {
	p, ok := s.peers[node]
	if !ok && len(s.peers) >= maxNodes {
		return
	}
	p.key = keyIdx
	if src.IsValid() {
		src = src.Unmap().WithZone("")
		if p.Addr != src {
			p.Addr = src
			s.peers[node] = p
			s.savePeers()
			return
		}
	}
	s.peers[node] = p
}

type outFrame struct {
	to  netip.Addr
	buf []byte
}

// frames builds one frame of kind (notice or hello) for every known node, signed with the key that node last used.
func (s *Server) frames(kind, mode, cause string, back time.Duration, left time.Duration) []outFrame {
	var out []outFrame
	names := make([]string, 0, len(s.peers))
	for n := range s.peers {
		names = append(names, n)
	}
	sort.Strings(names)
	st := s.w.State(s.cfg.Pair)
	for _, n := range names {
		p := s.peers[n]
		if !p.Addr.IsValid() {
			continue
		}
		k := p.key
		if k < 0 || k >= len(s.cfg.Keys) {
			k = 0
		}
		s.seq++
		f := Frame{Kind: kind, Node: n, Wit: s.cfg.Name, Pair: s.cfg.Pair, Boot: s.boot, Seq: s.seq, TS: s.Now().Unix(), Mode: mode, Cause: cause,
			BackMS: back.Milliseconds(), Holder: st.Holder, Epoch: st.Epoch, Start: left.Milliseconds()}
		out = append(out, outFrame{p.Addr, Encode(s.cfg.Keys[k], f)})
	}
	return out
}

func send(pc net.PacketConn, port int, fr []outFrame) {
	for _, o := range fr {
		_, _ = pc.WriteTo(o.buf, &net.UDPAddr{IP: o.to.AsSlice(), Port: port})
	}
}

// Hello sends the signed hello (contract 9.13) to every node whose address is known, noticeTries times; a witness that knows no node yet sends nothing (the nodes' next
// probe tells them the boot has changed).
func (s *Server) Hello(pc net.PacketConn) {
	s.mu.Lock()
	_, _, left := s.w.Mode(s.Mono())
	fr := s.frames(KindHello, lease.ModeStartup, "", 0, left)
	s.mu.Unlock()
	for i := 0; i < noticeTries && len(fr) > 0; i++ {
		send(pc, s.NodePort, fr)
		time.Sleep(noticeGap)
	}
}

// Announce is the witness's death knell (contract 9.13): stop granting, flush the state so the restart honours it, then send the signed faulted notice with a cause to
// every node whose address is known. why is `shutdown`, or `shutdown-planned` when the intent file says maintenance (with its back time).
func (s *Server) Announce(pc net.PacketConn) {
	s.mu.Lock()
	s.stopping = true
	s.w.Stop()
	if s.cfg.StatePath != "" {
		if err := lease.SaveState(s.cfg.StatePath, s.w.State(s.cfg.Pair)); err != nil && s.Logf != nil {
			s.Logf("cannot flush %s: %v", s.cfg.StatePath, err)
		}
	}
	cause, back := lease.CauseShutdown, time.Duration(0)
	if in, ok := ReadIntent(s.cfg.IntentPath); ok && in.Why == "maintenance" {
		cause, back = lease.CauseShutdownPlanned, time.Duration(in.BackMS)*time.Millisecond
	}
	if s.cfg.IntentPath != "" {
		_ = os.Remove(s.cfg.IntentPath)
	}
	fr := s.frames(KindNotice, lease.ModeFaulted, cause, back, 0)
	s.mu.Unlock()
	if s.Logf != nil {
		s.Logf("stopping (%s): notice to %d node(s)", cause, len(fr))
	}
	for i := 0; i < noticeTries && len(fr) > 0; i++ {
		send(pc, s.NodePort, fr)
		time.Sleep(noticeGap)
	}
	s.WriteStatus()
}

// Intent is what `dmzd-witness stop --maintenance` leaves for the running witness.
type Intent struct {
	Why    string `json:"why"`
	BackMS int64  `json:"back_ms"`
}

// ReadIntent reads the intent file; ok is false when there is none (a plain stop).
func ReadIntent(path string) (Intent, bool) {
	if path == "" {
		return Intent{}, false
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return Intent{}, false
	}
	var in Intent
	if json.Unmarshal(b, &in) != nil || in.Why == "" {
		return Intent{}, false
	}
	return in, true
}

// WriteIntent writes the intent file (on tmpfs).
func WriteIntent(path string, in Intent) error {
	b, _ := json.Marshal(in)
	return lease.WriteFileAtomic(path, append(b, '\n'))
}

// startPeersWriter saves the peers file in the background; the returned func ends it after a save that was asked for.
func (s *Server) startPeersWriter() func() {
	dirty, done := make(chan struct{}, 1), make(chan struct{})
	s.mu.Lock()
	s.peersDirty = dirty
	s.mu.Unlock()
	go func() {
		defer close(done)
		for range dirty {
			s.mu.Lock()
			b := s.peersJSON()
			s.mu.Unlock()
			s.writePeers(b)
		}
	}()
	return func() {
		s.mu.Lock()
		s.peersDirty = nil
		s.mu.Unlock()
		close(dirty)
		<-done
	}
}

// Serve reads datagrams from pc until ctx ends, answering each in turn (one pair, two nodes, a few datagrams a second: no concurrency needed). It sends the hello
// when it starts and, when ctx ends (SIGTERM, which also reaches a witness that is PID 1), the notice before it closes pc.
func (s *Server) Serve(ctx context.Context, pc net.PacketConn) error {
	if s.cfg.IntentPath != "" {
		_ = os.Remove(s.cfg.IntentPath) // an old intent must not colour this run's stop
	}
	stopWriter := s.startPeersWriter()
	defer stopWriter()
	go s.Hello(pc)
	go func() {
		t := time.NewTicker(statusEvery)
		defer t.Stop()
		s.WriteStatus()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.WriteStatus()
			}
		}
	}()
	go func() { <-ctx.Done(); _ = pc.SetReadDeadline(time.Now()) }()
	buf := make([]byte, MaxFrame+1)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				s.Announce(pc)
				pc.Close()
				return nil
			}
			return err
		}
		var src netip.Addr
		if ua, ok := addr.(*net.UDPAddr); ok {
			src, _ = netip.AddrFromSlice(ua.IP)
		}
		if out, ok := s.HandleFrom(buf[:n], src); ok {
			if _, err := pc.WriteTo(out, addr); err != nil && s.Logf != nil {
				s.Logf("answer to %s: %v", addr, err)
			}
		}
	}
}
