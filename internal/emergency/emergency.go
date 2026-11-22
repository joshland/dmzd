// SPDX-License-Identifier: GPL-2.0-only

// Package emergency is the emergency API listener (R-CLI-58, R-API-13, R-SEC-45; contract docs/contracts/emergency-listener.md): a temporary TLS listener
// on one address, one temporary firewall rule that admits one source network to its port, and a token minted for it alone. The Manager keeps all three
// together and reverts them together: at the end of the time, at `off`, and at the start of dmzd after a crash.
package emergency

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

// The lifetime of a listener (R-CLI-58): the default when --for is not given, and the hard maximum. A longer request is refused, not cut.
const (
	DefaultSeconds = 30 * 60
	MaxSeconds     = 60 * 60
)

// RuleComment marks the temporary rule in the input chain of table inet dmz.
const RuleComment = "dmzd-emergency"

// Nets is a list of source networks. On the wire it is a JSON list; a single JSON string (the form before Q-CLI-17, also in an old state file) is read as a
// list of one.
type Nets []string

// UnmarshalJSON accepts a list or one string.
func (n *Nets) UnmarshalJSON(b []byte) error {
	var one string
	if json.Unmarshal(b, &one) == nil {
		if one == "" {
			*n = nil
		} else {
			*n = Nets{one}
		}
		return nil
	}
	var many []string
	if err := json.Unmarshal(b, &many); err != nil {
		return err
	}
	*n = many
	return nil
}

// String joins the networks for messages.
func (n Nets) String() string { return strings.Join(n, ", ") }

// Request is `dmzctl emergency listen-on`. Seconds 0 means the default. Address and From may be empty: Resolve fills them (Q-CLI-17).
type Request struct {
	Iface   string `json:"iface"`
	Address string `json:"address"`
	From    Nets   `json:"from"`
	Seconds int    `json:"seconds"`
}

// RFC1918 are the networks `--from` defaults to when the listener address is private and the interface is not WAN-side (R-CLI-58, Q-CLI-17).
var RFC1918 = Nets{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}

func isRFC1918(a netip.Addr) bool {
	a = a.Unmap()
	if !a.Is4() {
		return false
	}
	for _, n := range RFC1918 {
		if netip.MustParsePrefix(n).Contains(a) {
			return true
		}
	}
	return false
}

var ifaceRE = regexp.MustCompile(`^[A-Za-z0-9_.:@-]{1,15}$`)

// ParseFor reads --for ("10m", "90s", "1h"); the empty string is 0, the default.
func ParseFor(s string) (int, error) {
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("--for %q: give a duration such as 10m (default 30m, at most 60m)", s)
	}
	return int(d / time.Second), nil
}

// Refusal is an error of Resolve or Validate: the request is not allowed (the API answers 422), as opposed to a step that failed.
type Refusal struct{ Err error }

func (r *Refusal) Error() string { return r.Err.Error() }
func (r *Refusal) Unwrap() error { return r.Err }

// Plan is what Resolve learned about the interface.
type Plan struct {
	AddressOnIface bool // the listener address is already on the interface (it is not added, nor removed later)
	WanSide        bool // the address or one address of the interface is WAN-side (R-API-8)
}

// Resolve reads the interface (`ip -j addr show dev IF` through run), fills the defaults of Q-CLI-17 and validates the result; it is run by dmzctl before the
// daemon is asked and again by the daemon (Manager.Start). wan lists the WAN-side addresses (api.WanSideAddrs); nil when unknown. Nothing is changed.
func Resolve(ctx context.Context, run apply.Runner, wan []netip.Addr, r Request) (Request, Plan, error) {
	var pl Plan
	if r.Iface == "" {
		return r, pl, errors.New("--iface is required")
	}
	if !ifaceRE.MatchString(r.Iface) {
		return r, pl, fmt.Errorf("%q is not an interface name (letters, digits and _.:@- , at most 15)", r.Iface)
	}
	res := run.Run(ctx, apply.Cmd{Argv: []string{"ip", "-j", "addr", "show", "dev", r.Iface}})
	if !res.OK() {
		return r, pl, failed("read the addresses of "+r.Iface, res)
	}
	have, err := ifaceAddrs(res.Stdout)
	if err != nil {
		return r, pl, fmt.Errorf("could not read the addresses of %s: %v", r.Iface, err)
	}
	if len(have) == 0 {
		return r, pl, fmt.Errorf("%s has no address: give it one first (nothing was changed)", r.Iface)
	}
	isWan := func(a netip.Addr) bool {
		for _, w := range wan {
			if w.Unmap() == a.Unmap() {
				return true
			}
		}
		return false
	}
	for _, a := range have {
		if isWan(a) {
			pl.WanSide = true
		}
	}
	if r.Address == "" {
		var priv, pub []netip.Addr
		for _, a := range have {
			switch {
			case !a.Is4():
			case isRFC1918(a):
				priv = append(priv, a)
			default:
				pub = append(pub, a)
			}
		}
		switch {
		case len(priv) == 1:
			r.Address = priv[0].String()
		case len(priv) > 1:
			var l []string
			for _, a := range priv {
				l = append(l, a.String())
			}
			return r, pl, fmt.Errorf("%s has several private addresses (%s): name one with --address", r.Iface, strings.Join(l, ", "))
		case len(pub) > 0:
			return r, pl, fmt.Errorf("%s has no private IPv4 address; a public address is used only when --address names it, and then --from is required", r.Iface)
		default:
			return r, pl, fmt.Errorf("%s has no IPv4 address: name the one to listen on with --address and give --from", r.Iface)
		}
	}
	addr, err := netip.ParseAddr(r.Address)
	if err != nil {
		return r, pl, fmt.Errorf("--address %q: give one IP address, not a name", r.Address)
	}
	if err := checkAddr(addr); err != nil {
		return r, pl, err
	}
	for _, a := range have {
		if a.Unmap() == addr.Unmap() {
			pl.AddressOnIface = true
		}
	}
	if isWan(addr) {
		pl.WanSide = true
	}
	if len(r.From) == 0 {
		if !isRFC1918(addr) || pl.WanSide {
			why := "a public address"
			if pl.WanSide {
				why = "a WAN-side interface"
			}
			return r, pl, fmt.Errorf("--from is required for %s (a source network such as 198.51.100.0/24); the listener never admits every address", why)
		}
		r.From = append(Nets(nil), RFC1918...)
	}
	r, err = Validate(r)
	return r, pl, err
}

// ifaceAddrs reads the JSON of `ip -j addr show`: the usable addresses (link-local IPv6 is skipped).
func ifaceAddrs(js string) ([]netip.Addr, error) {
	var l []struct {
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(js), &l); err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, i := range l {
		for _, ai := range i.AddrInfo {
			if a, err := netip.ParseAddr(ai.Local); err == nil && !a.IsLinkLocalUnicast() {
				out = append(out, a)
			}
		}
	}
	return out, nil
}

func checkAddr(addr netip.Addr) error {
	if addr.IsUnspecified() {
		return fmt.Errorf("--address %s is a wildcard: it would answer on every interface; give one address", addr)
	}
	if addr.IsMulticast() || addr.IsLoopback() {
		return fmt.Errorf("--address %s is not a unicast address of this box", addr)
	}
	return nil
}

// Validate refuses what the emergency listener must not do (R-CLI-58) and returns the request with its defaults filled: a wildcard address, a name, a missing
// or match-all --from, a duration over the hard maximum, an interface name that is not one. Address and From must be set here (Resolve defaults them).
func Validate(r Request) (Request, error) {
	if r.Iface == "" {
		return r, errors.New("--iface is required")
	}
	if !ifaceRE.MatchString(r.Iface) {
		return r, fmt.Errorf("%q is not an interface name (letters, digits and _.:@- , at most 15)", r.Iface)
	}
	addr, err := netip.ParseAddr(r.Address)
	if err != nil {
		return r, fmt.Errorf("--address %q: give one IP address, not a name", r.Address)
	}
	if err := checkAddr(addr); err != nil {
		return r, err
	}
	if len(r.From) == 0 {
		return r, errors.New("--from is required (a source network such as 198.51.100.0/24); the listener never admits every address")
	}
	var froms Nets
	seen := map[string]bool{}
	for _, f := range r.From {
		from, err := netip.ParsePrefix(f)
		if err != nil {
			return r, fmt.Errorf("--from %q: give a CIDR network such as 198.51.100.0/24", f)
		}
		if from.Bits() == 0 {
			return r, fmt.Errorf("--from %s admits every address; name the network that may connect", from)
		}
		if from.Addr().Is4() != addr.Is4() {
			return r, fmt.Errorf("--from %s and --address %s must be of the same family", from, addr)
		}
		if k := from.Masked().String(); !seen[k] {
			seen[k] = true
			froms = append(froms, k)
		}
	}
	switch {
	case r.Seconds < 0:
		return r, errors.New("--for must be a positive duration")
	case r.Seconds == 0:
		r.Seconds = DefaultSeconds
	case r.Seconds > MaxSeconds:
		return r, fmt.Errorf("--for is over the maximum of %d minutes", MaxSeconds/60)
	}
	r.Address, r.From = addr.String(), froms
	return r, nil
}

// Status is what `emergency status`, GET /v1/emergency and doctor show. It never holds the token.
type Status struct {
	Open        bool      `json:"open"`
	Iface       string    `json:"iface,omitempty"`
	Address     string    `json:"address,omitempty"`
	From        Nets      `json:"from,omitempty"`
	Port        int       `json:"port,omitempty"`
	Started     time.Time `json:"started,omitempty"`
	Expires     time.Time `json:"expires,omitempty"`
	SecondsLeft int       `json:"seconds_left,omitempty"`
	TokenAge    int       `json:"token_age_seconds,omitempty"`
	WanSide     bool      `json:"wan_side,omitempty"`
}

// state is /run/dmz/emergency.json: enough to revert, nothing secret.
type state struct {
	Status
	AddressAdded bool `json:"address_added"`
	Handle       int  `json:"rule_handle"`
}

// Manager runs one listener at a time. Run executes ip and nft; Mint creates the token (only its hash is kept by the caller) and Revoke removes it; Serve
// binds the TLS listener and returns its stop function. Wan, when set, lists the WAN-side addresses (api.WanSideAddrs) so the status can say so.
type Manager struct {
	Run    apply.Runner
	Now    func() time.Time
	Path   string // the state file
	Port   int
	Mint   func() (string, error)
	Revoke func()
	Serve  func(addr string) (stop func(), err error)
	Wan    func() []netip.Addr
	// Log receives one line when Recover removes or cannot restore a listener (never a token). HaveToken, when set, says whether the listener's token
	// file still exists; without it Recover assumes it does.
	Log       func(string)
	HaveToken func() bool

	mu   sync.Mutex
	st   *state
	stop func()
}

func (m *Manager) sh(ctx context.Context, argv ...string) apply.Result {
	return m.Run.Run(ctx, apply.Cmd{Argv: argv})
}

func failed(what string, r apply.Result) error {
	msg := strings.TrimSpace(r.Stderr)
	if r.Err != nil {
		msg = r.Err.Error()
	}
	return fmt.Errorf("could not %s: %s (nothing was left behind)", what, msg)
}

var handleRE = regexp.MustCompile(`# handle (\d+)`)

func prefixOf(from Nets) netip.Prefix {
	if len(from) == 0 {
		return netip.Prefix{}
	}
	p, _ := netip.ParsePrefix(from[0])
	return p
}

// saddrExpr is the source match: one network as is, several as an anonymous set (Q-CLI-17).
func saddrExpr(from Nets) []string {
	fam := "ip"
	if prefixOf(from).Addr().Is6() {
		fam = "ip6"
	}
	if len(from) == 1 {
		return []string{fam, "saddr", from[0]}
	}
	return []string{fam, "saddr", "{ " + strings.Join(from, ", ") + " }"}
}

// insertRule puts the one temporary rule at the top of the input chain, so that nothing above it drops the packet first, and returns its handle.
func (m *Manager) insertRule(ctx context.Context, s *state) error {
	argv := append([]string{"nft", "--echo", "--handle", "insert", "rule", "inet", "dmz", "input", "iifname", s.Iface}, saddrExpr(s.From)...)
	argv = append(argv, "tcp", "dport", strconv.Itoa(s.Port), "accept", "comment", RuleComment)
	r := m.sh(ctx, argv...)
	if !r.OK() {
		return failed("insert the firewall rule", r)
	}
	h := handleRE.FindStringSubmatch(r.Stdout)
	if h == nil {
		return errors.New("could not insert the firewall rule: nft did not report its handle")
	}
	s.Handle, _ = strconv.Atoi(h[1])
	return nil
}

// ruleThere reports whether the rule with s.Handle is in the chain.
func (m *Manager) ruleThere(ctx context.Context, s *state) bool {
	r := m.sh(ctx, "nft", "-a", "list", "chain", "inet", "dmz", "input")
	for _, ln := range strings.Split(r.Stdout, "\n") {
		if strings.Contains(ln, RuleComment) && strings.Contains(ln, "# handle "+strconv.Itoa(s.Handle)) {
			return true
		}
	}
	return false
}

func (m *Manager) save(s *state) error {
	b, _ := json.Marshal(s)
	if err := os.MkdirAll(filepath.Dir(m.Path), 0o755); err != nil {
		return err
	}
	tmp := m.Path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.Path)
}

func (m *Manager) load() *state {
	b, err := os.ReadFile(m.Path)
	if err != nil {
		return nil
	}
	var s state
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}

// revert undoes what s holds: the rule (when it is still there), the address (only when we added it), the token, the state file.
func (m *Manager) revert(ctx context.Context, s *state) {
	if s.Handle != 0 && m.ruleThere(ctx, s) {
		m.sh(ctx, "nft", "delete", "rule", "inet", "dmz", "input", "handle", strconv.Itoa(s.Handle))
	}
	if s.AddressAdded {
		m.sh(ctx, "ip", "addr", "del", hostPrefix(s.Address), "dev", s.Iface)
	}
	if m.Revoke != nil {
		m.Revoke()
	}
	_ = os.Remove(m.Path)
}

func hostPrefix(a string) string {
	if ad, err := netip.ParseAddr(a); err == nil {
		return netip.PrefixFrom(ad, ad.BitLen()).String()
	}
	return a
}

func (m *Manager) status(s *state) Status {
	if s == nil {
		return Status{}
	}
	st := s.Status
	st.Open = true
	if left := int(s.Expires.Sub(m.Now()) / time.Second); left > 0 {
		st.SecondsLeft = left
	} else {
		st.SecondsLeft = 0
	}
	st.TokenAge = int(m.Now().Sub(s.Started) / time.Second)
	return st
}

// Status is the open listener, or Open false.
func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.status(m.st)
}

// Start opens the listener and returns its status and the token (once; the caller prints it and keeps nothing). One at a time: a second start is refused
// with the first one's state. A step that fails undoes the steps before it.
func (m *Manager) Start(ctx context.Context, r Request) (Status, string, error) {
	var wan []netip.Addr
	if m.Wan != nil {
		wan = m.Wan()
	}
	r, pl, err := Resolve(ctx, m.Run, wan, r) // the daemon never trusts the client's checks (Q-CLI-17)
	if err != nil {
		return Status{}, "", &Refusal{Err: err}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st != nil {
		st := m.status(m.st)
		return st, "", fmt.Errorf("an emergency listener is already open on %s:%d for %s, %d s left; `dmzctl emergency off` first", st.Address, st.Port, st.From, st.SecondsLeft)
	}
	now := m.Now()
	s := &state{Status: Status{Iface: r.Iface, Address: r.Address, From: r.From, Port: m.Port, Started: now, Expires: now.Add(time.Duration(r.Seconds) * time.Second)}}
	s.WanSide = pl.WanSide
	// the address, only when the interface lacks it (the interface has some address: Resolve refused a bare one)
	if !pl.AddressOnIface {
		if a := m.sh(ctx, "ip", "addr", "add", hostPrefix(r.Address), "dev", r.Iface); !a.OK() {
			return Status{}, "", failed("add the address", a)
		}
		s.AddressAdded = true
	}
	if err := m.insertRule(ctx, s); err != nil {
		m.revert(ctx, s)
		return Status{}, "", err
	}
	if err := m.save(s); err != nil {
		m.revert(ctx, s)
		return Status{}, "", fmt.Errorf("could not write %s: %w", m.Path, err)
	}
	tok, err := m.Mint()
	if err != nil {
		m.revert(ctx, s)
		return Status{}, "", fmt.Errorf("could not mint the token: %w", err)
	}
	stop, err := m.Serve(netip.AddrPortFrom(netip.MustParseAddr(r.Address), uint16(m.Port)).String())
	if err != nil {
		m.revert(ctx, s)
		return Status{}, "", fmt.Errorf("could not bind the listener: %w", err)
	}
	m.st, m.stop = s, stop
	return m.status(s), tok, nil
}

// Stop closes the listener and reverts everything; with none open it is a no-op that still clears leftovers of a crashed daemon.
func (m *Manager) Stop(ctx context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopLocked(ctx)
	return nil
}

func (m *Manager) stopLocked(ctx context.Context) {
	s := m.st
	if s == nil {
		s = m.load()
	}
	if m.stop != nil {
		m.stop()
	}
	m.st, m.stop = nil, nil
	if s != nil {
		m.revert(ctx, s)
	}
}

// Tick is run every few seconds by the daemon: it ends an expired listener, and puts the rule back when an apply replaced table inet dmz and dropped it.
func (m *Manager) Tick(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.st == nil {
		return
	}
	if !m.Now().Before(m.st.Expires) {
		m.stopLocked(ctx)
		return
	}
	if !m.ruleThere(ctx, m.st) {
		if m.insertRule(ctx, m.st) == nil {
			_ = m.save(m.st)
		}
	}
}

// ReadStatus reads the state file at path as `emergency status` shows it (doctor, R-DOC-7, reads it from another process); Open false when there is none.
func ReadStatus(path string, now time.Time) Status {
	m := &Manager{Path: path, Now: func() time.Time { return now }}
	return m.status(m.load())
}

// Recover runs at the start of dmzd (R-CLI-58). A listener in the state file belongs to a daemon that is gone; its listener died with it, but its rule, its
// address and its token (the hash in the token file) are still there. With time left the listener is re-established: the same address and port, the same
// expiry, the same token (never minted again, never printed), the rule kept when the live table still has it and inserted once when it does not. When the
// expiry has passed, or the interface, the address, the token file or the bind cannot be restored, everything is removed and the reason is logged.
func (m *Manager) Recover(ctx context.Context) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s := m.load()
	if s == nil {
		if m.Revoke != nil {
			m.Revoke()
		}
		return
	}
	if !m.Now().Before(s.Expires) {
		m.logf("emergency listener on %s:%d expired at %s while dmzd was down: removed", s.Address, s.Port, s.Expires.Format(time.RFC3339))
		m.revert(ctx, s)
		return
	}
	if err := m.restore(ctx, s); err != nil {
		m.logf("emergency listener on %s:%d not re-established: %v: removed", s.Address, s.Port, err)
		m.revert(ctx, s)
	}
}

func (m *Manager) logf(format string, a ...any) {
	if m.Log != nil {
		m.Log(fmt.Sprintf(format, a...))
	}
}

// restore puts a state that still has time left back in service. On an error the caller reverts s (s.Handle is kept current so the revert finds the rule).
func (m *Manager) restore(ctx context.Context, s *state) error {
	if m.HaveToken != nil && !m.HaveToken() {
		return errors.New("its token file is gone")
	}
	l := m.sh(ctx, "ip", "-o", "addr", "show", "dev", s.Iface)
	if !l.OK() {
		return fmt.Errorf("cannot read the addresses of %s: %s", s.Iface, strings.TrimSpace(l.Stderr))
	}
	if !strings.Contains(l.Stdout, " "+s.Address+"/") {
		if !s.AddressAdded {
			return fmt.Errorf("address %s is no longer on %s and dmzd had not added it", s.Address, s.Iface)
		}
		if a := m.sh(ctx, "ip", "addr", "add", hostPrefix(s.Address), "dev", s.Iface); !a.OK() {
			return fmt.Errorf("cannot add the address again: %s", strings.TrimSpace(a.Stderr))
		}
	}
	// the rule: the first one carrying this comment stays, a duplicate is removed, none is inserted when one is there
	var handles []int
	for _, ln := range strings.Split(m.sh(ctx, "nft", "-a", "list", "chain", "inet", "dmz", "input").Stdout, "\n") {
		if h := handleRE.FindStringSubmatch(ln); h != nil && strings.Contains(ln, RuleComment) {
			n, _ := strconv.Atoi(h[1])
			handles = append(handles, n)
		}
	}
	if len(handles) == 0 {
		if err := m.insertRule(ctx, s); err != nil {
			return err
		}
	} else {
		s.Handle = handles[0]
		for _, h := range handles[1:] {
			m.sh(ctx, "nft", "delete", "rule", "inet", "dmz", "input", "handle", strconv.Itoa(h))
		}
	}
	if err := m.save(s); err != nil {
		return fmt.Errorf("cannot write %s: %w", m.Path, err)
	}
	stop, err := m.Serve(netip.AddrPortFrom(netip.MustParseAddr(s.Address), uint16(s.Port)).String())
	if err != nil {
		return fmt.Errorf("cannot bind: %w", err)
	}
	m.st, m.stop = s, stop
	return nil
}
