// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Clock is the time source and the way to wait; the daemon uses RealClock, tests a fake.
type Clock interface {
	Now() float64 // epoch seconds
	Sleep(d time.Duration)
}

// RealClock is the wall clock.
type RealClock struct{}

func (RealClock) Now() float64 { return float64(time.Now().UnixNano()) / 1e9 }

func (RealClock) Sleep(d time.Duration) { time.Sleep(d) }

// System is everything the guard does to the machine. Paths are the logical ones of internal/paths (the implementation applies DMZ_ROOT, paths.RP).
// Implementations must be safe for concurrent use: the observations of one tick run in parallel (11.4) and the sync tasks run beside the loop.
type System interface {
	Transport
	// Ping is `ping -c 1 -W 1 [-I dev] addr` with a 3 s timeout; false on any failure.
	Ping(addr, dev string) bool
	// ReadFile reads a file; any error means "missing".
	ReadFile(p string) ([]byte, error)
	// WriteAtomic writes a temp file next to p, sets the mode, takes the owner of the directory ownerOf when that is not "", and renames (the
	// parent directory exists: see MkdirAll).
	WriteAtomic(p string, data []byte, mode os.FileMode, ownerOf string) error
	// WriteInPlace writes the bytes into p without truncating it, so keepalived's inotify never sees an empty file (11.3 hold file).
	WriteInPlace(p string, data []byte) error
	// Remove deletes a file; a missing file is not an error.
	Remove(p string) error
	MkdirAll(p string) error
	Exists(p string) bool
	// FlockHeld reports whether some process holds a flock on p, without taking it (/proc/locks): the guard must never make an apply busy (Q-HA-46).
	FlockHeld(p string) bool
	ModTime(p string) (float64, error)
	SetModTime(p string, t float64) error
	// Which is true when the program is in PATH.
	Which(name string) bool
	// Run runs a program with output discarded and returns its exit status; an error when it cannot run or times out.
	Run(argv []string, timeout time.Duration) (int, error)
	// KeaState is Kea's HA state of this server (status-get on the control socket, 1 s timeout), ok false when it cannot be read.
	KeaState() (state string, ok bool)
	// Log writes one line to the guard's log; the implementation prefixes "dmz-ha-guard: " (11.10.8).
	Log(msg string)
}

// Config is what the guard reads from the configuration (ha, ha.takeback, wan, lan, dhcp); R-SW-22 lists what a reload may change.
type Config struct {
	Settings
	HAPeer  string // ha.peer: the peer's address on the HA link
	HAAddr  string // this node's address on the HA link (the listener binds it)
	PeerLAN string // ha.peer_lan
	Witness string // ha.witness address, "" when none
	LANName string
	// Underlay is the shared-WAN pair's underlay NIC (the standby's WAN-side link); LinkFitness turns on the link fitness of R-HA-41 (a shared-WAN pair).
	Underlay    string
	LinkFitness bool
	WANName     string
	SyncPort    int
	HasDHCP     bool // the config has a DHCP LAN: the sync gate waits for Kea
	// KeaNative is true while Kea's HA channel is not on the overlay (the pair is not paired, R-SW-43, Q-HA-28): an overlay outage cannot cut it, so the
	// Kea takeover gate has nothing to hold and stays released. The zero value (the overlay carries it) gates.
	KeaNative bool
	// OverlayPeer and OverlayIface are the peer's inner overlay address and the overlay interface (Q-HA-9): observed, as the damping class overlay, once
	// the interface exists. "" when the pair has no overlay.
	OverlayPeer  string
	OverlayIface string
	// WANGateway is the WAN gateway of a VIP pair with wan.mode gateway: the guard observes it as the damping class wan and writes the verdict keepalived tracks
	// (paths.HAWanFile, R-HA-25, R-HA-33). "" when not observed.
	WANGateway string
	// WANFall is ha.wan_check.fall (Q-HA-34): the WAN input is down only after this many consecutive missed gateway pings; 0 means model.DefaultWanFall.
	WANFall int
	// NoLease is a VIP pair (R-HA-33): there is no shared WAN address and no dhcpcd lease to follow, so the guard pulls none.
	NoLease bool
	// Damping is the flap damper's parameters per class and the role-change limiter's (R-HA-25, R-HA-30); nil means the defaults (a pointer so that Config stays comparable).
	Damping *DampConfig
}

// PeerURL is http://<ha.peer>:<sync_port>, for the Transport.
func (c Config) PeerURL() string { return "http://" + c.HAPeer + ":" + strconv.Itoa(c.SyncPort) }

// Guard is the daemon's logic (11.3): it observes, steps the Machine once a second, owns the hold file, the status file and the takeback state.
type Guard struct {
	Clock Clock
	Sys   System
	// Spawn runs a background task (the sync tasks, the handover); the default is a goroutine. Tests run it inline.
	Spawn func(func())
	// Listener, when set, is called every loop turn until it returns nil (the sync server may need the HA address first; 11.3). Ready is called
	// once, after the hold file is written (sd_notify READY=1).
	Listener func() error
	Ready    func()
	// LLProbe, when set (ha.link.mode linklocal only), returns the state of the link-local heartbeat paths (Q-HA-9, R-SW-36).
	LLProbe func() []LLState
	// KeaGate, when set, holds the standby's Kea out of partner-down while the peer is heard on a native path (Q-HA-14 option (a), keagate.go).
	KeaGate KeaGate
	// LeaseProbe, when set (a pair with ha.witness_lease only), is the lease hook: called once a tick with the observation and this node's phase, it returns the lease's verdicts for
	// the machine (contract ha-lease 9.2). nil: no witness, today's behaviour byte for byte.
	LeaseProbe func(o Obs, phase string) *LeaseView

	mu           sync.Mutex
	wanName      atomic.Value // string: cfg.WANName for wanPresent, which runs outside mu (Reload writes cfg under it)
	cfg          Config
	secret       []byte
	machine      *Machine
	replay       *Replay
	flagsCT      bool
	flagsLease   bool
	syncGen      int
	lastPeerV    string
	lastPull     float64
	tbSaved      *Flaps
	damp         *Damping
	drift        driftObs // R-HA-34
	limSaved     []byte
	prevVRRP     string
	operatorAt   float64 // when the operator last acted (takeback, the maintenance flag changed): a role change soon after is the operator's (Q-HA-41)
	maintSeen    bool
	prevMaint    bool
	wanMisses    int // consecutive missed WAN gateway pings (Q-HA-34)
	stopping     atomic.Bool
	rebind       bool
	listenerOK   bool
	gateHeld     bool // the last gate verdict that KeaGate accepted
	gateKnown    bool // gateHeld is valid (a failed call makes it unknown, so the verdict is repeated, after a back-off)
	gateBusy     bool // a gate call is in flight: the gate never runs in the tick (a slow Kea must not slow the machine)
	gateFailed   bool // the last call failed, for the verdict gateFailWant
	gateFailWant bool
	gateRetryAt  float64
	gateFailMsg  string
	linkDB       [3]linkDebounce // WAN, LAN, HA
	lastLinks    *LinkState
	peerByeAt    float64 // when the peer announced its stop (byeDoc); hasBye is false again once the peer answers
	hasBye       bool
	byeRole      string // R-HA-42: what the peer's knell said (link-local frame: role and why; the sync channel says "active" only)
	byeWhy       string
	listenerGen  int // R-SW-34: bumped by every rebind request: a listener call that started before it must not mark the new address bound
}

// NewGuard builds the guard. It resumes as the holder when /run/dmz/ha.state says MASTER and the shared device exists (11.4, R-SW-14), then loads
// the takeback state file (R-SW-15).
func NewGuard(cfg Config, secret []byte, clock Clock, sys System) *Guard {
	g := &Guard{Clock: clock, Sys: sys, Spawn: func(f func()) { go f() }, cfg: cfg, secret: secret}
	g.wanName.Store(cfg.WANName)
	g.replay = NewReplay(clock.Now)
	resume := g.vrrp() == "MASTER" && g.wanPresent() // /run is tmpfs: a boot never resumes
	g.machine = NewMachine(clock.Now(), cfg.Settings, nil, resume)
	g.loadFlaps()
	g.initDamping()
	return g
}

// SetLocal sets the local-time function of window mode (default time.Local).
func (g *Guard) SetLocal(f func(float64) time.Time) {
	g.mu.Lock()
	g.machine.Local = f
	g.mu.Unlock()
}

// Machine returns the state machine; callers must not use it while the guard runs.
func (g *Guard) Machine() *Machine { return g.machine }

// HoldsWAN reports whether this node is the active one: keepalived MASTER with the shared WAN device present (the death knell's `role`, R-HA-42).
func (g *Guard) HoldsWAN() bool { return g.vrrp() == "MASTER" && g.wanPresent() }

// Stop is SIGTERM: nothing that happens now is a failed takeback (R-SW-21). The caller then ends Run; the state is saved on the way out.
func (g *Guard) Stop() {
	g.stopping.Store(true)
	g.mu.Lock()
	g.machine.Stopping = true
	g.mu.Unlock()
}

// ---- files

func (g *Guard) readStripped(p string) (string, bool) {
	b, err := g.Sys.ReadFile(p)
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(b)), true
}

func (g *Guard) vrrp() string {
	s, _ := g.readStripped(paths.HAStateFile)
	return strings.ToUpper(s)
}

func (g *Guard) wanPresent() bool {
	name, _ := g.wanName.Load().(string)
	return g.Sys.Exists("/sys/class/net/" + name)
}

// noLease is true in a VIP pair: nothing to copy (R-HA-33).
func (g *Guard) noLease() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.cfg.NoLease
}

func (g *Guard) leaseFile() string {
	return path.Join(paths.DhcpcdLeaseDir, g.cfg.WANName+".lease")
}

func (g *Guard) writeHold(hold bool) {
	want := []byte("0\n")
	if hold {
		want = []byte("1\n")
	}
	if err := g.Sys.WriteInPlace(paths.HAHoldFile, want); err != nil {
		g.Sys.Log("cannot write " + paths.HAHoldFile + ": " + err.Error())
	}
}

func (g *Guard) loadFlaps() {
	raw, err := g.Sys.ReadFile(paths.HATakebackFile)
	if err != nil {
		return
	}
	if err := g.machine.Load(raw, g.Clock.Now()); err != nil {
		g.Sys.Log(fmt.Sprintf("ignoring the corrupt takeback state %s: %v", paths.HATakebackFile, err))
		return
	}
	d := g.machine.Dump()
	g.tbSaved = &d
}

// SaveFlaps writes the takeback state atomically and only when it changed; an empty state removes the file (11.10.4).
func (g *Guard) SaveFlaps() {
	g.mu.Lock()
	d := g.machine.Dump()
	g.mu.Unlock()
	g.saveFlapsDump(d)
}

func (g *Guard) saveFlapsDump(d Flaps) {
	if g.tbSaved != nil && d.Equal(*g.tbSaved) {
		return
	}
	var err error
	if d.Empty() {
		err = g.Sys.Remove(paths.HATakebackFile)
	} else if err = g.Sys.MkdirAll(path.Dir(paths.HATakebackFile)); err == nil {
		err = g.Sys.WriteAtomic(paths.HATakebackFile, []byte(d.JSON()), 0o600, "")
	}
	if err != nil {
		g.Sys.Log("cannot save " + paths.HATakebackFile + ": " + err.Error())
		return
	}
	g.tbSaved = &d
}

// LeaseSummary parses the lease env file (11.10.5); nil when there is no LEASE_IP.
func (g *Guard) LeaseSummary() *Lease {
	text, _ := g.readStripped(paths.HALeaseEnv)
	env := map[string]string{}
	for _, ln := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(ln, "="); ok {
			env[k] = v
		}
	}
	if env["LEASE_IP"] == "" {
		return nil
	}
	exp := int64(0)
	obt, e1 := strconv.ParseInt(strings.TrimSpace(orZero(env["LEASE_OBTAINED"])), 10, 64)
	lt, e2 := strconv.ParseInt(strings.TrimSpace(orZero(env["LEASE_TIME"])), 10, 64)
	if e1 == nil && e2 == nil {
		exp = obt + lt
	}
	return &Lease{Address: env["LEASE_IP"], Gateway: env["LEASE_ROUTER"], Expires: exp}
}

func orZero(s string) string {
	if s == "" {
		return "0"
	}
	return s
}

// ---- probes

// role is this node's role in the pair, the node id of the signed channel (R-SW-42).
func (g *Guard) role() string {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.machine.Role
}

func (g *Guard) peerCall(method, p string, body []byte, timeout time.Duration) (int, []byte, error) {
	st, b, _, err := g.peerCallTimed(method, p, body, timeout)
	return st, b, err
}

// peerCallTimed is peerCall that records the peer's clock reading of a verified answer (R-HA-34), also when the call fails as "answer too old".
func (g *Guard) peerCallTimed(method, p string, body []byte, timeout time.Duration) (int, []byte, *Timing, error) {
	g.mu.Lock()
	secret := g.secret
	g.mu.Unlock()
	st, b, tm, err := PeerCallTimed(secret, g.role(), g.Sys, method, p, body, timeout, g.Clock.Now)
	g.noteChannel(tm)
	return st, b, tm, err
}

func (g *Guard) peerState() *PeerState {
	st, body, _, err := g.peerCallTimed("GET", "/state", nil, 1500*time.Millisecond)
	if err != nil || st != 200 {
		return nil
	}
	var j struct {
		Role      string  `json:"role"`
		VRRP      *string `json:"vrrp"`
		Ready     bool    `json:"ready"`
		Hold      bool    `json:"hold"`
		Reason    string  `json:"reason"`
		Phase     string  `json:"phase"`
		Syncing   *string `json:"syncing"`
		WanHolder bool    `json:"wan_holder"`
		Lease     *struct {
			Address string `json:"address"`
			Gateway string `json:"gateway"`
			Expires int64  `json:"expires"`
		} `json:"lease"`
		Time  int64      `json:"time"`
		Links *LinkState `json:"links"`
	}
	if json.Unmarshal(body, &j) != nil {
		return nil
	}
	var lk *LinkState
	if j.Links != nil {
		l := *j.Links
		lk = &l
	}
	p := &PeerState{Links: lk, Role: j.Role, Ready: j.Ready, Hold: j.Hold, Reason: j.Reason, Phase: j.Phase, WanHolder: j.WanHolder, Time: j.Time, Raw: peerRaw(body)}
	if j.VRRP != nil {
		p.VRRP = *j.VRRP
	}
	if j.Syncing != nil {
		p.Syncing = *j.Syncing
	}
	if j.Lease != nil {
		p.Lease = &Lease{j.Lease.Address, j.Lease.Gateway, j.Lease.Expires}
	}
	return p
}

// observe takes the observations of one tick, the probes in parallel (11.4).
func (g *Guard) observe() Obs {
	g.mu.Lock()
	cfg, phase := g.cfg, g.machine.Phase
	g.mu.Unlock()
	var wg sync.WaitGroup
	var peer *PeerState
	var ha, lan, wit bool
	run := func(f func()) {
		wg.Add(1)
		go func() { defer wg.Done(); f() }()
	}
	run(func() { peer = g.peerState() })
	run(func() { ha = g.Sys.Ping(cfg.HAPeer, "") })
	if cfg.PeerLAN != "" { // a VIP pair may not name the peer's LAN address (R-DNSN-6): no LAN path then
		run(func() { lan = g.Sys.Ping(cfg.PeerLAN, cfg.LANName) })
	}
	if cfg.Witness != "" {
		run(func() { wit = g.Sys.Ping(cfg.Witness, cfg.LANName) })
	}
	var gwUp bool
	gw := ""
	if cfg.LinkFitness && g.wanPresent() { // the holder's WAN link: the shared device has carrier and the ISP's gateway answers on it (R-HA-41)
		if l := g.LeaseSummary(); l != nil {
			gw = l.Gateway
		}
		if gw != "" {
			run(func() { gwUp = g.Sys.Ping(gw, cfg.WANName) })
		}
	}
	var ovl, wan bool
	watchOverlay := cfg.OverlayPeer != "" && g.Sys.Exists("/sys/class/net/"+cfg.OverlayIface) // before the pin there is no interface and no path
	if watchOverlay {
		run(func() { ovl = g.Sys.Ping(cfg.OverlayPeer, cfg.OverlayIface) })
	}
	if cfg.WANGateway != "" {
		run(func() { wan = g.Sys.Ping(cfg.WANGateway, cfg.WANName) })
	}
	wg.Wait()
	o := Obs{Peer: peer, HAPing: ha, LANPing: lan, VRRP: g.vrrp()}
	if g.LLProbe != nil {
		o.LL = g.LLProbe()
	}
	if cfg.Witness != "" {
		o.WitnessPing = &wit
	}
	if watchOverlay {
		o.Overlay = &ovl
	}
	if cfg.WANGateway != "" {
		o.WAN = &wan
	}
	if cfg.HasDHCP && phase == PhaseSync {
		if st, ok := g.Sys.KeaState(); ok {
			o.Kea = st
		} else {
			o.Kea = KeaUnreadable
		}
	}
	g.mu.Lock()
	o.CTDone, o.LeaseDone = g.flagsCT, g.flagsLease
	g.mu.Unlock()
	if cfg.LinkFitness {
		carrier := func(n string) bool {
			v, ok := g.readStripped("/sys/class/net/" + n + "/carrier")
			return ok && v == "1"
		}
		wanRaw := true
		if g.wanPresent() {
			wanRaw = carrier(cfg.WANName) && (gw == "" || gwUp)
		} else if cfg.Underlay != "" { // a standby has no shared device: its WAN-side link is the underlay NIC
			wanRaw = carrier(cfg.Underlay)
		}
		now := g.Clock.Now()
		g.mu.Lock()
		l := LinkState{WAN: g.linkDB[0].feed(now, wanRaw), LAN: g.linkDB[1].feed(now, carrier(cfg.LANName)), HA: g.linkDB[2].feed(now, o.Peer != nil || o.HAPing)}
		g.lastLinks = &l
		g.mu.Unlock()
		o.Links = &l
	}
	g.mu.Lock()
	for _, l := range o.LL { // R-HA-42: the peer's knell on a link-local path (contract 9.5); it moves nothing, it changes what may be concluded about the peer
		if b := l.Bye; b != nil && b.At > g.peerByeAt {
			g.peerByeAt, g.byeRole, g.byeWhy = b.At, b.Role, b.Why
			if b.Role == "active" {
				g.hasBye = true
			}
			g.Sys.Log("the peer's guard announced its stop on " + l.Iface + " (" + b.Role + ", " + b.Why + ")")
		}
	}
	if o.Peer != nil && o.Peer.VRRP == "MASTER" {
		g.hasBye = false // the peer is the active node again: the announcement is over (while its stopping guard still answers, phase fenced, it is not)
	}
	o.PeerBye = g.hasBye && g.Clock.Now()-g.peerByeAt < 120
	g.mu.Unlock()
	o.WANPresent = g.wanPresent()
	o.Applying = g.Sys.FlockHeld(paths.ApplyLockFile) // Q-HA-46: an apply's own link interruptions do not move the role
	if m, ok := g.readStripped(paths.HAMaintFile); ok && m != "" && m != "0" {
		o.Maint = true
	}
	if h, ok := g.readStripped(paths.HAHeldFile); ok && h != "" && h != "0" { // R-HA-59: the persistent hold (keepalived is in FAULT) counts as maintenance
		o.Maint = true
	}
	g.mu.Lock()
	if g.maintSeen && g.prevMaint != o.Maint {
		g.operatorAt = g.Clock.Now() // Q-HA-41: the operator switched maintenance
	}
	g.maintSeen, g.prevMaint = true, o.Maint
	g.mu.Unlock()
	if g.LeaseProbe != nil {
		o.Lease = g.LeaseProbe(o, phase)
	}
	return o
}

// ---- what the sync channel serves (11.10.1)

// StateDoc is the answer of GET /state.
func (g *Guard) StateDoc() string {
	g.mu.Lock()
	st := g.machine.Status(g.Clock.Now())
	g.mu.Unlock()
	v := g.vrrp()
	doc := obj{{"role", st.Role}, {"vrrp", nullable(v)}, {"ready", st.Ready}, {"hold", st.Hold}, {"reason", st.Reason},
		{"phase", st.Phase}, {"syncing", nullable(st.Syncing)}, {"wan_holder", g.wanPresent() && v == "MASTER"}, {"lease", g.LeaseSummary().enc()},
		{"time", int64(g.Clock.Now())}}
	g.mu.Lock()
	lk := g.lastLinks
	g.mu.Unlock()
	if lk != nil { // R-HA-41: the peer decides on these whether this node is fit; only a shared-WAN pair with link fitness has them
		doc = append(doc, kv{"links", linksObj(*lk)})
	}
	return pyEncode(doc)
}

func (g *Guard) leaseDoc(_ []byte) (int, []byte, error) {
	data, err := g.Sys.ReadFile(g.leaseFile())
	var mt float64
	if err == nil {
		mt, err = g.Sys.ModTime(g.leaseFile())
	}
	if err != nil {
		return 404, []byte(pyEncode(obj{{"error", "no lease"}})), nil
	}
	env, _ := g.readStripped(paths.HALeaseEnv)
	env = g.withRouterMAC(env)
	return 200, []byte(pyEncode(obj{{"lease_b64", base64.StdEncoding.EncodeToString(data)}, {"mtime", mt}, {"env", env}})), nil
}

// withRouterMAC adds the lease router's hardware address from this node's neighbour table to the env the standby pulls (R-SW-47): the standby cannot ask the ISP
// for it (it sends nothing on the WAN) and the router's address is the same for both nodes. Anything unusual (no router, no complete entry, an env that does
// not parse) leaves the env as it was.
func (g *Guard) withRouterMAC(env string) string {
	e, err := ParseLeaseEnv(env)
	if err != nil || e.Router == "" {
		return env
	}
	arp, err := g.Sys.ReadFile("/proc/net/arp")
	if err != nil {
		return env
	}
	name, _ := g.wanName.Load().(string)
	mac := ArpMAC(string(arp), e.Router, name)
	if mac == "" {
		return env
	}
	e.RouterMAC = mac
	return e.Text()
}

func (g *Guard) releaseDoc(_ []byte) (int, []byte, error) {
	g.mu.Lock()
	ok, why := g.machine.OnReleaseRequest(g.Clock.Now())
	g.mu.Unlock()
	return 200, []byte(pyEncode(obj{{"ok", ok}, {"why", why}})), nil
}

// byeDoc is the peer's death knell over the sync channel (contract ha-lease 9.5): its guard is stopping on purpose, after it stopped using the WAN. It only changes what this node may
// conclude about the peer (Obs.PeerBye, read by the lease hook of a witness pair); it moves nothing by itself.
func (g *Guard) byeDoc(_ []byte) (int, []byte, error) {
	g.mu.Lock()
	g.peerByeAt, g.hasBye, g.byeRole, g.byeWhy = g.Clock.Now(), true, "active", "stop"
	g.mu.Unlock()
	g.Sys.Log("the peer's guard announced its stop (death knell)")
	return 200, []byte(pyEncode(obj{{"ok", true}})), nil
}

// SendBye tells the peer that this guard is stopping (contract 9.5); the caller has fenced this node first. One try, bounded by the call's timeout; a lost knell falls back to timeouts.
func (g *Guard) SendBye() bool {
	st, _, err := g.peerCall("POST", "/bye", nil, time.Second)
	return err == nil && st == 200
}

// HandleSync serves one request of the sync channel: the three calls of 11.10.1 behind the signature and replay checks.
func (g *Guard) HandleSync(req Request) Reply {
	g.mu.Lock()
	secret := g.secret
	g.mu.Unlock()
	h := map[[2]string]Handler{
		{"GET", "/state"}:    func([]byte) (int, []byte, error) { return 200, []byte(g.StateDoc()), nil },
		{"GET", "/lease"}:    g.leaseDoc,
		{"POST", "/release"}: g.releaseDoc,
		{"POST", "/bye"}:     g.byeDoc,
	}
	return Serve(secret, g.role(), h, g.replay, req)
}

// ---- sync tasks

// PullLease copies the active node's dhcpcd lease and its summary (11.3).
func (g *Guard) PullLease() bool {
	st, body, err := g.peerCall("GET", "/lease", nil, 2500*time.Millisecond)
	if err != nil || st != 200 {
		return false
	}
	var j struct {
		B64   string  `json:"lease_b64"`
		Mtime float64 `json:"mtime"`
		Env   string  `json:"env"`
	}
	if json.Unmarshal(body, &j) != nil {
		return false
	}
	data, err := base64.StdEncoding.DecodeString(j.B64)
	if err != nil {
		return false
	}
	// R-SW-41: the peer's lease is checked whole before anything is written (no partial write)
	if err := CheckLeaseBlob(data); err != nil {
		g.Sys.Log("sync: lease from the peer refused: " + err.Error())
		return false
	}
	var env *LeaseEnv
	if strings.TrimSpace(j.Env) != "" {
		e, err := ParseLeaseEnv(j.Env)
		if err != nil {
			g.Sys.Log("sync: lease env from the peer refused: " + err.Error())
			return false
		}
		env = &e
	}
	lf := g.leaseFile()
	d := path.Dir(lf)
	if g.Sys.MkdirAll(d) != nil {
		return false
	}
	if cur, err := g.Sys.ReadFile(lf); err != nil || !bytes.Equal(cur, data) {
		if g.Sys.WriteAtomic(lf, data, 0o640, d) != nil {
			return false
		}
	}
	_ = g.Sys.SetModTime(lf, j.Mtime) // dhcpcd decides on expiry from the file's mtime
	if env != nil {
		_ = g.Sys.MkdirAll(path.Dir(paths.HALeaseEnv))
		text := env.Text() // written from the typed record, never the peer's bytes (R-SW-41)
		if cur, err := g.Sys.ReadFile(paths.HALeaseEnv); err != nil || string(cur) != text {
			if g.Sys.WriteAtomic(paths.HALeaseEnv, []byte(text), 0o644, "") != nil {
				return false
			}
		}
	}
	return true
}

func (g *Guard) syncStart() {
	g.mu.Lock()
	g.syncGen++
	gen := g.syncGen
	g.flagsCT, g.flagsLease = false, false
	g.mu.Unlock()
	g.Spawn(func() {
		ok := false
		if g.Sys.Which("conntrackd") {
			rc, err := g.Sys.Run([]string{"conntrackd", "-C", paths.ConntrackdConf, "-n"}, 10*time.Second)
			ok = err == nil && rc == 0
		}
		got := g.noLease()
		for i := 0; i < 5 && !got; i++ {
			got = g.PullLease()
			if got || g.stopping.Load() {
				break
			}
			g.Clock.Sleep(time.Second)
		}
		g.mu.Lock()
		defer g.mu.Unlock()
		if gen == g.syncGen {
			g.flagsCT, g.flagsLease = true, true // done, whether or not it worked: the sync gate is a wait, not a requirement
			if !ok {
				g.machine.log("sync: conntrackd -n failed (continuing)")
			}
			if !got {
				g.machine.log("sync: no lease from the peer (continuing)")
			}
		}
	})
}

func (g *Guard) takebackStart() {
	g.Spawn(func() {
		got := g.PullLease() // the final lease first
		ok, why := false, ""
		st, body, err := g.peerCall("POST", "/release", []byte("{}"), 3*time.Second)
		if err != nil {
			why = err.Error()
		} else {
			var j struct {
				OK  bool   `json:"ok"`
				Why string `json:"why"`
			}
			_ = json.Unmarshal(body, &j)
			ok, why = st == 200 && j.OK, j.Why
		}
		fl, rl := "NOT copied", "refused: "+why
		if got {
			fl = "copied"
		}
		if ok {
			rl = "accepted"
		}
		g.mu.Lock()
		g.machine.log("takeback: final lease " + fl + "; release " + rl)
		g.mu.Unlock()
	})
}

// ---- the loop

// Start writes the hold file before keepalived reads it (R-SW-5; 0 only when resuming) and calls Ready.
func (g *Guard) Start() {
	_ = g.Sys.MkdirAll(paths.RunDir)
	g.mu.Lock()
	hold := g.machine.HoldNow()
	g.mu.Unlock()
	g.writeHold(hold)
	if g.Ready != nil {
		g.Ready()
	}
}

// Tick is one round: observe, step, act, write (11.4).
func (g *Guard) Tick() {
	o := g.observe()
	now := g.Clock.Now()
	g.gateKea(o)
	g.mu.Lock()
	m := g.machine
	do, dampEvents := g.dampObs(o, now)
	wanDown := do.WAN != nil && !*do.WAN
	m.Step(now, do)
	want, hold := append([]string(nil), m.Want...), m.HoldNow()
	events := append(dampEvents, m.Events...)
	m.Events = nil
	g.mu.Unlock()
	events = append(events, g.driftStep(now, o.LL)...) // R-HA-34: the peer's clock; an alarm only, nothing in the machine reads it
	for _, w := range want {
		switch w {
		case "sync_start":
			g.syncStart()
		case "takeback":
			g.takebackStart()
		}
	}
	for _, e := range events {
		g.Sys.Log(e)
	}
	// a standby follows the active node's lease: every LEASE_PULL seconds and after every change of the peer's state
	pv := ""
	if o.Peer != nil {
		pv = o.Peer.VRRP
	}
	if !g.noLease() && o.peerActive() && o.VRRP != "MASTER" && (now-g.lastPull >= LeasePull || pv != g.lastPeerV) {
		g.lastPull = now
		g.Spawn(func() { g.PullLease() })
	}
	g.lastPeerV = pv
	w := "0"
	if hold {
		w = "1"
	}
	if cur, _ := g.readStripped(paths.HAHoldFile); cur != w {
		g.writeHold(hold) // also repairs a keepalived restart that reset the file
	}
	if o.WAN != nil { // the damped WAN verdict, which keepalived tracks instead of its own gateway ping (a down is never delayed, rule 1)
		wv := "0"
		if wanDown {
			wv = "1"
		}
		if cur, _ := g.readStripped(paths.HAWanFile); cur != wv {
			if err := g.Sys.WriteInPlace(paths.HAWanFile, []byte(wv+"\n")); err != nil {
				g.Sys.Log("cannot write " + paths.HAWanFile + ": " + err.Error())
			}
		}
	}
	g.SaveFlaps()
	g.saveLimiter()
	g.writeStatus(o, now)
}

// StatusJSON is the content of /run/dmz/ha.guard (11.10.3).
func (g *Guard) StatusJSON(o Obs, now float64) string {
	g.mu.Lock()
	st := g.machine.Status(now)
	g.mu.Unlock()
	holder := "none"
	if o.VRRP == "MASTER" {
		holder = "self"
	} else if o.peerActive() {
		holder = "peer"
	}
	pairs := st.pairs()
	pairs = append(pairs, kv{"time", now}, kv{"vrrp", nullable(o.VRRP)}, kv{"wan_present", g.wanPresent()},
		kv{"peer", obj{{"state", o.Peer.enc()}, {"ha_ping", o.HAPing}, {"lan_ping", o.LANPing}, {"witness_ping", o.WitnessPing}}},
		kv{"lease", g.LeaseSummary().enc()}, kv{"holder", holder})
	if o.Links != nil { // R-HA-41: a shared-WAN pair only; the status of every other pair stays byte-identical
		g.mu.Lock()
		alarm := g.machine.LinkAlarm
		g.mu.Unlock()
		pairs = append(pairs, kv{"links", linksObj(*o.Links)}, kv{"link_alarm", nullable(alarm)})
	}
	g.mu.Lock()
	byeAt, byeRole, byeWhy := g.peerByeAt, g.byeRole, g.byeWhy
	g.mu.Unlock()
	if byeAt > 0 && now-byeAt < 120 { // R-HA-42: the peer announced its stop; absent otherwise, so the status of a pair that never had one stays byte-identical
		pairs = append(pairs, kv{"peer_bye", obj{{"role", byeRole}, {"why", byeWhy}, {"age", int64(now - byeAt)}}})
	}
	if len(o.LL) > 0 { // only in linklocal mode: the v4 status stays byte-identical (Q-HA-9)
		l := make([]any, len(o.LL))
		for i, p := range o.LL {
			l[i] = p.enc()
		}
		pairs = append(pairs, kv{"ll_paths", l})
	}
	if o.Lease != nil && o.Lease.StatusJSON != "" { // a witness pair only: the status stays byte-identical without one
		pairs = append(pairs, kv{"witness", raw(o.Lease.StatusJSON)})
	}
	g.mu.Lock()
	rep := g.damp.Report(now)
	g.mu.Unlock()
	if rep != nil { // flap damping and the role-change limiter (R-HA-25 rule 6, R-HA-30); absent until the first tick
		pairs = append(pairs, kv{"damping", rep})
	}
	if clk := g.driftReport(); clk != nil { // R-HA-34: the peer's clock offset; absent until a reading exists
		pairs = append(pairs, kv{"clock", clk})
	}
	return pyEncode(pairs)
}

func (g *Guard) writeStatus(o Obs, now float64) {
	if err := g.Sys.WriteAtomic(paths.HAGuardFile, []byte(g.StatusJSON(o, now)), 0o644, ""); err != nil {
		g.Sys.Log("tick failed: cannot write " + paths.HAGuardFile + ": " + err.Error())
	}
}

// ---- the control socket (11.10.2)

func truthy(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case bool:
		return x
	case string:
		return x != ""
	case json.Number:
		f, _ := x.Float64()
		return f != 0
	case []any:
		return len(x) > 0
	case map[string]any:
		return len(x) > 0
	}
	return true
}

// Control answers one line of the control socket: the request is one JSON object, the answer one JSON object plus "\n" (11.10.2).
func (g *Guard) Control(line []byte) []byte {
	answer := func(o obj) []byte { return []byte(pyEncode(o) + "\n") }
	fail := func(msg string) []byte { return answer(obj{{"ok", false}, {"message", msg}}) }
	var req map[string]any
	dec := json.NewDecoder(bytes.NewReader(bytes.TrimSpace(line)))
	dec.UseNumber()
	if len(bytes.TrimSpace(line)) == 0 {
		req = map[string]any{}
	} else if err := dec.Decode(&req); err != nil {
		return fail(err.Error())
	}
	now := g.Clock.Now()
	switch req["cmd"] {
	case "takeback":
		if truthy(req["reset"]) {
			g.mu.Lock()
			g.machine.Reset()
			d := g.machine.Dump()
			g.mu.Unlock()
			g.saveFlapsDump(d)
			return answer(obj{{"ok", true}, {"message", "takeback counter reset: automatic takeback is armed again"}})
		}
		g.mu.Lock()
		g.operatorAt = now // Q-HA-41
		ok, msg := g.machine.TakebackCmd(now)
		g.mu.Unlock()
		return answer(obj{{"ok", ok}, {"message", msg}})
	case "takeover": // 11.14, Q-LEASE-6 rule 4: the admin's forced takeover; the CLI asked for confirmation
		if !truthy(req["force"]) {
			return fail("takeover: only the forced takeover exists (\"force\": true)")
		}
		who, _ := req["who"].(string)
		if who == "" {
			who = "an admin (unnamed)"
		}
		g.mu.Lock()
		ok, msg := g.machine.ForceCmd(now, who)
		g.mu.Unlock()
		g.Sys.Log("takeover --force by " + who + ": " + msg)
		return answer(obj{{"ok", ok}, {"message", msg}})
	case "ratelimit": // R-HA-30: the operator's reset of the role-change limiter
		if !truthy(req["reset"]) {
			return fail("ratelimit: say what to do (\"reset\": true)")
		}
		g.mu.Lock()
		evs := g.damp.ResetLimiter()
		g.mu.Unlock()
		for _, e := range evs {
			g.Sys.Log(e)
		}
		g.saveLimiter()
		return answer(obj{{"ok", true}, {"message", "role-change counter reset: this node may initiate takeback again"}})
	case "status":
		g.mu.Lock()
		st := g.machine.Status(now)
		g.mu.Unlock()
		return answer(obj{{"ok", true}, {"status", raw(st.JSON())}})
	}
	return fail("unknown command")
}

// ---- reload and run

// Reload is SIGHUP (11.3, R-SW-22): the new settings apply without a change of state. A key shorter than 32 bytes is refused and the running
// settings stay. A changed HA address, sync port or key sets NeedRebind: the daemon closes its listener and binds a new one.
func (g *Guard) Reload(cfg Config, key []byte) (changed []string, err error) {
	if len(key) < MinKey {
		err = fmt.Errorf("reload refused, the sync key is missing or shorter than %d bytes", MinKey)
		g.Sys.Log(err.Error())
		return nil, err
	}
	g.mu.Lock()
	oldBind := [3]string{g.cfg.HAAddr, strconv.Itoa(g.cfg.SyncPort), string(g.secret)}
	g.cfg, g.secret = cfg, key
	g.wanName.Store(cfg.WANName)
	changed = g.machine.Reconfigure(cfg.Settings)
	if dc, err := cfg.Damping.effective(); err != nil {
		g.Sys.Log("reload: the damping settings are refused, the running ones stay: " + err.Error())
	} else {
		g.damp.SetConfig(dc)
	}
	if [3]string{cfg.HAAddr, strconv.Itoa(cfg.SyncPort), string(key)} != oldBind {
		changed = append(changed, "sync listener rebound")
		g.rebind, g.listenerOK = true, false
		g.listenerGen++
	}
	g.mu.Unlock()
	msg := "nothing changed"
	if len(changed) > 0 {
		msg = strings.Join(changed, "; ")
	}
	g.Sys.Log("reloaded: " + msg)
	return changed, nil
}

// NeedRebind reports (and clears) that a reload changed the listener's address, port or key.
func (g *Guard) NeedRebind() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	r := g.rebind
	g.rebind = false
	return r
}

// Run is the loop: Start, then a tick every second until stop is closed; a tick that panics is logged and never kills the loop. The flap state is
// saved on the way out.
func (g *Guard) Run(stop <-chan struct{}) {
	g.Start()
	for {
		select {
		case <-stop:
			g.SaveFlaps()
			return
		default:
		}
		t := g.Clock.Now()
		g.safeTick()
		d := time.Duration((Tick - (g.Clock.Now() - t)) * float64(time.Second))
		g.Clock.Sleep(max(d, 50*time.Millisecond))
	}
}

func (g *Guard) safeTick() {
	defer func() {
		if r := recover(); r != nil {
			g.Sys.Log(fmt.Sprintf("tick failed: %v", r))
		}
	}()
	g.mu.Lock()
	need, gen := g.Listener != nil && !g.listenerOK, g.listenerGen
	g.mu.Unlock()
	if need {
		ok := g.Listener() == nil
		g.mu.Lock()
		if g.listenerGen == gen { // a reload that moved the address meanwhile leaves the listener to be bound again
			g.listenerOK = ok
		}
		g.mu.Unlock()
	}
	g.Tick()
}
