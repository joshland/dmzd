// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// DefaultPort is the overlay's UDP port when the document gives none (the ha path uses port+1).
const DefaultPort = 51900

// Opts are the choices of one run of the core.
type Opts struct {
	Paths   []string
	Window  int                         // minutes, each daemon's rollback window
	Ask     func(q string) bool         // the one question (nil: yes)
	Say     func(f string, a ...any)    // a line of output
	Journal bool                        // switch the command journal on on both nodes (Q-HA-36)
	Settle  time.Duration               // how long the overlay checks may take (90 s)
	Poll    time.Duration               // between two polls
	Now     func() time.Time            //
	Check   time.Duration               // how long a node may take to show its state after an apply (30 s)
	Wait    time.Duration               // how long to wait for both nodes to converge (ha add: the secondary's daemon just started); 0 = no wait
	Rand    func(b []byte) (int, error) // the prefix and the nonce
}

func (o *Opts) defaults() {
	if len(o.Paths) == 0 {
		o.Paths = []string{"lan"}
	}
	if o.Window == 0 {
		o.Window = 10
	}
	if o.Ask == nil {
		o.Ask = func(string) bool { return true }
	}
	if o.Say == nil {
		o.Say = func(string, ...any) {}
	}
	if o.Settle == 0 {
		o.Settle = 90 * time.Second
	}
	if o.Check == 0 {
		o.Check = 30 * time.Second
	}
	if o.Poll == 0 {
		o.Poll = 3 * time.Second
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Rand == nil {
		o.Rand = rand.Read
	}
}

// Result is what a run did.
type Result struct {
	Applied []string // the nodes whose document changed
	Tokens  int      // tokens made
	Revoked int
	Drift   []string // what differs between the nodes (reported, never pushed)
	Doctor  map[string]int
}

// side is one node during a run.
type side struct {
	n       Node
	f       *Facts
	name    string // hostname
	role    string
	doc     string // the new document
	same    bool   // its admin section is already the computed one
	pending string // the id of its apply that waits for its confirm
}

// Link is the core of `ha peer setup` and of the end of `ha add` (R-OVL-5; R-CLI-84 to R-CLI-86): p is the primary (this node), s the secondary.
func Link(ctx context.Context, p, s Node, o Opts) (*Result, error) {
	o.defaults()
	res := &Result{Doctor: map[string]int{}}
	P, S, err := preflight(ctx, p, s, o)
	if err != nil {
		return nil, err
	}
	if o.Journal {
		for _, x := range []*side{P, S} {
			if err := x.n.Journal(ctx); err != nil {
				o.Say("note: the command journal could not be switched on on %s: %v", x.name, err)
			}
		}
	}
	// R-CLI-84: the section
	plan, err := decide(P.f, S.f, o)
	if err != nil {
		return nil, err
	}
	o.Say("\nthe admin overlay of the pair: prefix %s, port %d, paths %s; %s is %s, %s is %s on the overlay",
		plan.prefix, plan.port, strings.Join(o.Paths, ","), P.name, overlayAddr(plan.prefix, 1), S.name, overlayAddr(plan.prefix, 2))
	o.Say("  %s reaches %s at %s (its own LAN address), and the other way at %s", P.name, S.name, S.f.OwnLAN, P.f.OwnLAN)
	for _, p := range o.Paths {
		if p == "ha" {
			o.Say("  on the ha path %s reaches %s at %s (on the HA link), and the other way at %s", P.name, S.name, P.f.HAPeer, S.f.HAPeer)
		}
	}
	o.Say("  each node gets admin.peer: the other node's overlay key (one per node, for every path), its API certificate's SHA-256 and a peer token made on it")
	o.Say("  each apply may change only: %s", strings.Join(overlayFiles(o.Paths), ", ")+", "+paths.NftFile+", "+paths.NftHold)
	o.Say("  order: %s (now %s) first, then %s (now %s); each under its daemon's %d-minute rollback window, confirmed only after the checks",
		standbyOf(P, S).name, standbyOf(P, S).f.State, activeOf(P, S).name, activeOf(P, S).f.State, o.Window)
	if !o.Ask("Set up the admin overlay and admin.peer on both nodes?") {
		return nil, errors.New("not confirmed: nothing was changed")
	}
	// the exchange (R-CLI-84): sealed from each node's pair key to its pinned peer
	nb := make([]byte, 16)
	if _, err := o.Rand(nb); err != nil {
		return nil, err
	}
	nonce := hex.EncodeToString(nb)
	// R-API-18, R-API-19 (Q-SEC-6): the primary's Prepare makes the pair CA when there is none and seals it to the secondary, whose Prepare takes it;
	// each node's API certificate is then the CA's, for its own key, naming the overlay addresses it is about to get
	po, err := P.n.Prepare(ctx, PrepareReq{Nonce: nonce, PeerName: S.name, Paths: o.Paths, Keep: S.f.TokenHash, Names: plan.selfAddrs(1)})
	if err != nil {
		return nil, fmt.Errorf("%s: %v", P.name, err)
	}
	so, err := S.n.Prepare(ctx, PrepareReq{Nonce: nonce, PeerName: P.name, Paths: o.Paths, Keep: P.f.TokenHash, Names: plan.selfAddrs(2), CA: po.CA})
	if err != nil {
		return nil, fmt.Errorf("%s: %v", S.name, err)
	}
	switch {
	case po.CAFingerprint == "":
		o.Say("  note: %s has no pair CA: the peer's certificate stays pinned", P.name)
	case so.CAFingerprint != po.CAFingerprint:
		return nil, fmt.Errorf("%s did not take the pair CA of %s (sha256 %s): stopped before any apply", S.name, P.name, short(po.CAFingerprint))
	default:
		made := "both nodes have it"
		if po.CACreated {
			made = "made on " + P.name
		}
		if so.CACreated {
			made += ", carried to " + S.name
		}
		o.Say("  pair CA sha256 %s (%s); the API certificates: %s %s, %s %s", short(po.CAFingerprint), made,
			P.name, issuedWord(po.CertIssued), S.name, issuedWord(so.CertIssued))
	}
	for _, x := range []*Offer{po, so} {
		if x.Created {
			res.Tokens++
		}
	}
	fromS, err := P.n.Accept(ctx, AcceptReq{Sealed: so.Sealed, Nonce: nonce}) // the secondary's values, proven to come from the pinned peer
	if err != nil {
		return nil, fmt.Errorf("%s: %v", P.name, err)
	}
	fromP, err := S.n.Accept(ctx, AcceptReq{Sealed: po.Sealed, Nonce: nonce})
	if err != nil {
		return nil, fmt.Errorf("%s: %v", S.name, err)
	}
	if fromP.CertSHA256 != po.Public.CertSHA256 || fromP.TokenHash != po.Public.TokenHash {
		return nil, fmt.Errorf("%s opened other values than %s sent: stopped", S.name, P.name)
	}
	pt, err := plan.section(fromS, S.f.OwnLAN, P.f.HAPeer)
	if err != nil {
		return nil, err
	}
	st, err := plan.section(fromP, P.f.OwnLAN, S.f.HAPeer)
	if err != nil {
		return nil, err
	}
	for _, x := range []struct {
		sd   *side
		text string
	}{{P, pt}, {S, st}} {
		x.sd.same = sameYAML(x.sd.f.Admin, x.text)
		b, err := config.ReplaceSections([]byte(x.sd.f.Doc), []string{"admin"}, map[string]string{"admin": x.text})
		if err != nil {
			return nil, fmt.Errorf("%s: %v", x.sd.name, err)
		}
		x.sd.doc = string(b)
	}
	// R-CLI-85: the applies, standby first
	first, second := standbyOf(P, S), activeOf(P, S)
	if err := applyOne(ctx, first, o, false); err != nil {
		return nil, err
	}
	if err := checkStandby(ctx, first, o); err != nil {
		rollbackAll(ctx, o, first)
		return nil, err
	}
	if err := applyOne(ctx, second, o, false); err != nil {
		rollbackAll(ctx, o, first)
		return nil, err
	}
	if err := checkActive(ctx, second, first, o); err != nil {
		rollbackAll(ctx, o, second, first)
		return nil, err
	}
	// the overlay with both windows open
	drift, err := overlayChecks(ctx, P, S, o)
	if err != nil {
		rollbackAll(ctx, o, second, first)
		return nil, err
	}
	res.Drift = drift
	for _, d := range drift {
		o.Say("  DRIFT %s", d)
	}
	if len(drift) > 0 {
		o.Say("  the nodes differ: decide which node is right, then push from the primary (Q-HA-38); nothing was pushed")
	}
	for _, x := range []*side{first, second} {
		if x.pending == "" {
			continue
		}
		if err := x.n.Confirm(ctx, x.pending); err != nil {
			return nil, fmt.Errorf("the confirm on %s failed: %v (its window rolls it back; run dmzctl ha peer setup again)", x.name, err)
		}
		o.Say("  confirmed on %s", x.name)
		res.Applied = append(res.Applied, x.name)
	}
	// older peer tokens: each node keeps only the one the other node now holds
	for _, x := range []struct {
		sd   *side
		peer string
		keep string
	}{{P, S.name, po.Public.TokenHash}, {S, P.name, so.Public.TokenHash}} {
		n, err := x.sd.n.Revoke(ctx, RevokeReq{PeerName: x.peer, Keep: x.keep})
		if err != nil {
			o.Say("note: older peer tokens on %s were not revoked: %v", x.sd.name, err)
		}
		res.Revoked += n
	}
	if len(res.Applied) > 0 { // the primary's confirm asks the secondary to pull the tunnel keys (peer-sync contract section 4)
		keysPulled(ctx, S, o)
	}
	for _, x := range []*side{P, S} {
		d, err := x.n.Doctor(ctx)
		if err != nil {
			o.Say("doctor on %s: %v", x.name, err)
			continue
		}
		res.Doctor[x.name] = d.Code
		o.Say("\ndmzctl doctor on %s (exit %d):\n%s", x.name, d.Code, strings.TrimRight(d.Text, "\n"))
	}
	if len(res.Applied) == 0 {
		o.Say("\nnothing to do: both nodes already have this admin section; the checks above ran again")
	}
	return res, nil
}

// preflight is R-CLI-84's read-only refusals.
func preflight(ctx context.Context, p, s Node, o Opts) (*side, *side, error) {
	read := func() (*side, *side, error) {
		pf, err := p.Facts(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("this node: %v", err)
		}
		sf, err := s.Facts(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("the secondary: %v", err)
		}
		return &side{n: p, f: pf, name: pf.Hostname, role: pf.Role}, &side{n: s, f: sf, name: sf.Hostname, role: sf.Role}, nil
	}
	P, S, err := read()
	if err != nil {
		return nil, nil, err
	}
	deadline := o.Now().Add(o.Wait)
	for o.Wait > 0 && (!P.f.Converged || !S.f.Converged) && o.Now().Before(deadline) {
		time.Sleep(o.Poll)
		if P, S, err = read(); err != nil {
			return nil, nil, err
		}
	}
	for _, x := range []*side{P, S} {
		if x.f.DocErr != "" {
			return nil, nil, fmt.Errorf("the document of %s is invalid: %s", nameOr(x), x.f.DocErr)
		}
	}
	switch {
	case P.role != "primary":
		if P.role == "secondary" {
			return nil, nil, errors.New("this node is the secondary: run it on the primary (edits are made on the primary, Q-HA-38)")
		}
		return nil, nil, errors.New("this node is not part of a pair (no ha section)")
	case S.role != "secondary":
		return nil, nil, fmt.Errorf("%s is not the secondary of this pair (ha.role %q)", S.name, S.role)
	case P.f.Version != S.f.Version:
		return nil, nil, fmt.Errorf("dmzd %s here, %s on %s: upgrade the older node first (the backup first, peer-sync contract section 6)", P.f.Version, S.f.Version, S.name)
	}
	for _, x := range []*side{P, S} {
		switch {
		case x.f.State == "FAULT" && !x.f.Held:
			return nil, nil, fmt.Errorf("%s is in FAULT: fix the pair first (dmzctl ha status)", x.name)
		case x.f.Maint:
			return nil, nil, fmt.Errorf("%s is in maintenance: dmzctl ha maintenance off first", x.name)
		case !x.f.Daemon:
			return nil, nil, fmt.Errorf("the daemon does not run on %s (systemctl start dmzd)", x.name)
		case x.f.Pending != "":
			return nil, nil, fmt.Errorf("an apply waits for its confirm on %s (%s): confirm it (dmzctl confirm) or wait for its rollback; this run never confirms another run's apply", x.name, x.f.Pending)
		case !x.f.Converged:
			return nil, nil, fmt.Errorf("%s has not converged (%s): dmzctl converged", x.name, strings.Join(x.f.Reasons, "; "))
		case x.f.PairPub == "" || x.f.PeerPin == "":
			return nil, nil, fmt.Errorf("%s has no pair key or no pinned peer: run dmzctl ha pair on both consoles first", x.name)
		case !x.f.WG:
			return nil, nil, fmt.Errorf("wg is missing on %s: pacman -S wireguard-tools first (no package is installed during this change)", x.name)
		case x.f.SyncOff:
			o.Say("note: sync is switched off on %s; the overlay is set up, and the sync checks will say off", x.name)
		}
		if x.f.State == "FAULT" && x.f.Held { // field, 2026-12-31: a node held for its takeover is FAULT on purpose; the overlay does not touch the hold
			o.Say("note: %s is held (dmzctl ha hold): it stays in FAULT, the hold is kept; `dmzctl ha hold off` there when it may take over", x.name)
		}
	}
	if P.f.PeerPin != S.f.PairPub || S.f.PeerPin != P.f.PairPub {
		return nil, nil, errors.New("the pins do not match the nodes' pair keys: run dmzctl ha pair on both consoles first")
	}
	states := P.f.State + "/" + S.f.State
	if eff := roleState(P.f) + "/" + roleState(S.f); eff != "MASTER/BACKUP" && eff != "BACKUP/MASTER" {
		return nil, nil, fmt.Errorf("the pair is %s (%s/%s): one node MASTER and the other BACKUP are needed", states, P.name, S.name)
	}
	return P, S, nil
}

func nameOr(x *side) string {
	if x.name != "" {
		return x.name
	}
	return "a node"
}

// roleState is the node's VRRP state for this change, with a held node (FAULT on purpose, `dmzctl ha hold`, R-HA-59) counted as the standby:
// it carries nothing and the overlay does not touch the hold.
func roleState(f *Facts) string {
	if f.State == "FAULT" && f.Held {
		return "BACKUP"
	}
	return f.State
}

func standbyOf(a, b *side) *side {
	if roleState(a.f) == "BACKUP" {
		return a
	}
	return b
}

func activeOf(a, b *side) *side {
	if roleState(a.f) == "BACKUP" {
		return b
	}
	return a
}

// sectionPlan is the admin section both nodes get, before the exchange fills in each node's peer.
type sectionPlan struct {
	prefix netip.Prefix
	port   int64
	paths  []string
}

// selfAddrs are the overlay addresses node (1 the primary, 2 the secondary) gets on the plan's paths (model.AdminAddr, as the apply resolves them).
func (sp *sectionPlan) selfAddrs(node int) []string {
	var out []string
	for _, p := range sp.paths {
		out = append(out, model.AdminAddr(sp.prefix, p, node).String())
	}
	return out
}

func short(fp string) string {
	if len(fp) > 16 {
		return fp[:16] + "..."
	}
	return fp
}

func issuedWord(why string) string {
	if why == "" {
		return "unchanged"
	}
	return "issued (" + why + ")"
}

func overlayAddr(prefix netip.Prefix, node int) netip.Addr {
	b := prefix.Addr().As16()
	b[15] = byte(node)
	return netip.AddrFrom16(b)
}

// existingAdmin reads prefix and port of an admin section ("" none).
func existingAdmin(text string) (prefix netip.Prefix, port int64, err error) {
	if strings.TrimSpace(text) == "" {
		return netip.Prefix{}, 0, nil
	}
	var a struct {
		Prefix string `yaml:"prefix"`
		Port   int64  `yaml:"port"`
	}
	if err := yaml.Unmarshal([]byte(text), &a); err != nil {
		return netip.Prefix{}, 0, nil // a section that is not a mapping is replaced
	}
	if a.Prefix != "" {
		if p, perr := netip.ParsePrefix(a.Prefix); perr == nil && p.Bits() == 64 && p.Addr().Is6() && p.Addr().As16()[0]&0xfe == 0xfc && p == p.Masked() {
			prefix = p
		}
	}
	return prefix, a.Port, nil
}

// decide picks the prefix, the port and the endpoints (R-CLI-84).
func decide(pf, sf *Facts, o Opts) (*sectionPlan, error) {
	// R-CLI-84 (Q-OVL-1): one overlay key per node serves every path, so lan and ha are both accepted; each path needs the peer's IPv4 address on its link
	for _, f := range []*Facts{pf, sf} {
		if _, err := netip.ParseAddr(f.OwnLAN); err != nil {
			return nil, fmt.Errorf("%s has no static LAN address for the overlay's endpoint", f.Hostname)
		}
		for _, p := range o.Paths {
			if p != "ha" {
				continue
			}
			if a, err := netip.ParseAddr(f.HAPeer); err != nil || !a.Is4() {
				return nil, fmt.Errorf("--paths %s: the ha path needs the peer's IPv4 address on the HA link, and %s's ha.peer is %q", strings.Join(o.Paths, ","), f.Hostname, f.HAPeer)
			}
		}
	}
	pp, pport, _ := existingAdmin(pf.Admin)
	sp, sport, _ := existingAdmin(sf.Admin)
	plan := &sectionPlan{paths: o.Paths}
	switch {
	case pp.IsValid() && sp.IsValid() && pp != sp:
		return nil, fmt.Errorf("the nodes have different admin prefixes (%s on %s, %s on %s): remove the wrong one first", pp, pf.Hostname, sp, sf.Hostname)
	case pp.IsValid():
		plan.prefix = pp
	case sp.IsValid():
		plan.prefix = sp
	default:
		var used []netip.Prefix
		for _, f := range []*Facts{pf, sf} {
			for _, s := range f.V6 {
				if p, err := netip.ParsePrefix(s); err == nil {
					used = append(used, p)
				} else if a, err := netip.ParseAddr(s); err == nil {
					used = append(used, netip.PrefixFrom(a, 128))
				}
			}
		}
		for i := 0; i < 20 && !plan.prefix.IsValid(); i++ {
			b := make([]byte, 5)
			if _, err := o.Rand(b); err != nil {
				return nil, err
			}
			var a [16]byte
			a[0] = 0xfd
			copy(a[1:6], b)
			cand := netip.PrefixFrom(netip.AddrFrom16(a), 64)
			free := true
			for _, u := range used {
				if u.Overlaps(cand) {
					free = false
				}
			}
			if free {
				plan.prefix = cand
			}
		}
		if !plan.prefix.IsValid() {
			return nil, errors.New("no free unique-local /64 for the overlay")
		}
	}
	used := map[int64]bool{}
	for _, f := range []*Facts{pf, sf} {
		for _, u := range f.UDPPorts {
			used[u] = true
		}
	}
	want := pport
	if want == 0 {
		want = sport
	}
	if want == 0 {
		want = DefaultPort
	}
	for used[want] || used[want+1] {
		want += 2
	}
	plan.port = want
	return plan, nil
}

// section is one node's admin section: the common part and its peer (the other node's public values, its own LAN address for the lan path and, for the ha
// path, its address on the HA link: the ha.peer of the node the section is for). R-OVL-2 (Q-OVL-1): the peer has one overlay key for every path, so every
// path it sends must carry the same key; different keys come from a dmzd older than Q-OVL-1 and are refused rather than half-linked.
func (sp *sectionPlan) section(peer *Public, peerLAN, peerHA string) (string, error) {
	var b strings.Builder
	b.WriteString("enabled: true\n")
	if sp.port != DefaultPort {
		b.WriteString("port: " + strconv.FormatInt(sp.port, 10) + "\n")
	}
	b.WriteString("prefix: " + sp.prefix.String() + "\n")
	b.WriteString("paths: [" + strings.Join(sp.paths, ", ") + "]\n")
	b.WriteString("peer:\n")
	key := peer.WGKeys[sp.paths[0]]
	for _, p := range sp.paths {
		switch k := peer.WGKeys[p]; {
		case k == "":
			return "", fmt.Errorf("%s sent no overlay key for the %s path", peer.From, p)
		case k != key:
			return "", fmt.Errorf("%s sent a different overlay key for each path (a dmzd from before one key per node, Q-OVL-1): upgrade it and run again", peer.From)
		}
	}
	b.WriteString("  public_key: " + key + "\n")
	b.WriteString("  endpoints:\n")
	for _, p := range sp.paths {
		ep := peerLAN
		if p == "ha" {
			ep = peerHA
		}
		b.WriteString("    " + p + ": " + ep + "\n")
	}
	b.WriteString("  api_token_file: " + TokenFile + "\n")
	b.WriteString("  api_cert_sha256: " + peer.CertSHA256 + "\n")
	return b.String(), nil
}

// sameYAML compares two YAML texts by value.
func sameYAML(a, b string) bool {
	var x, y any
	if yaml.Unmarshal([]byte(a), &x) != nil || yaml.Unmarshal([]byte(b), &y) != nil {
		return false
	}
	return fmt.Sprint(norm(x)) == fmt.Sprint(norm(y))
}

func norm(v any) any {
	switch x := v.(type) {
	case map[string]any:
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out := make([]any, 0, 2*len(keys))
		for _, k := range keys {
			out = append(out, k, norm(x[k]))
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = norm(e)
		}
		return out
	}
	return v
}

// overlayFiles are the networkd files of the overlay's paths.
func overlayFiles(ps []string) []string {
	var out []string
	for _, p := range ps {
		out = append(out, "/etc/systemd/network/06-dmz-wgadm-"+p+".netdev", "/etc/systemd/network/26-dmz-wgadm-"+p+".network")
	}
	return out
}

var overlayFileRE = regexp.MustCompile(`^/etc/systemd/network/(06-dmz-wgadm-[a-z]+\.netdev|26-dmz-wgadm-[a-z]+\.network)$`)

// guard is the change-set guard (R-CLI-85): the overlay's networkd files and the two rulesets, nothing else; undo may remove overlay files.
func guard(name string, pr *PlanResult, undo bool) error {
	var bad []string
	if pr.Error != "" {
		bad = append(bad, "the plan fails: "+pr.Error)
	}
	for _, f := range pr.Files {
		if f != paths.NftFile && f != paths.NftHold && !overlayFileRE.MatchString(f) {
			bad = append(bad, "file "+f)
		}
	}
	for _, f := range pr.Removed {
		if !undo || !overlayFileRE.MatchString(f) {
			bad = append(bad, "removes "+f)
		}
	}
	for _, x := range pr.Packages {
		bad = append(bad, "package "+x)
	}
	for _, x := range pr.Services {
		bad = append(bad, "unit "+x)
	}
	for _, x := range pr.Drops {
		bad = append(bad, "link drop "+x)
	}
	if len(bad) > 0 {
		return fmt.Errorf("the plan on %s changes more than the admin overlay (%s): nothing was applied there; apply the other changes on their own first", name, strings.Join(bad, "; "))
	}
	return nil
}

// applyOne plans the node's new document, guards the change set and applies it under the window; a node whose plan is empty is left alone.
func applyOne(ctx context.Context, x *side, o Opts, undo bool) error {
	if x.same && !undo {
		o.Say("\n%s: its admin section is already this one: no apply", x.name)
		return nil
	}
	pr, err := x.n.Plan(ctx, x.doc)
	if err != nil {
		return fmt.Errorf("the plan on %s: %v", x.name, err)
	}
	if err := guard(x.name, pr, undo); err != nil {
		return err
	}
	if pr.Empty() {
		o.Say("\n%s: nothing to apply", x.name)
		return nil
	}
	o.Say("\napplying on %s (%s; rolls back by itself in %d minutes unless confirmed): %s", x.name, x.f.State, o.Window, strings.Join(append(pr.Files, pr.Removed...), ", "))
	id, err := x.n.Apply(ctx, ApplyReq{Doc: x.doc, Hash: pr.Hash, Window: o.Window})
	if err != nil {
		return fmt.Errorf("the apply on %s: %v", x.name, err)
	}
	x.pending = id
	return nil
}

// rollbackAll rolls back the nodes given, in that order, whose apply waits.
func rollbackAll(ctx context.Context, o Opts, xs ...*side) {
	for _, x := range xs {
		if x.pending == "" {
			continue
		}
		if err := x.n.Rollback(ctx); err != nil {
			o.Say("  the rollback on %s did not answer (%v): its window rolls it back in %d minutes at most", x.name, err, o.Window)
			continue
		}
		x.pending = ""
		o.Say("  rolled back on %s", x.name)
	}
}

// poll asks f until it returns "" or the time is up; the last answer is the error.
func poll(ctx context.Context, o Opts, limit time.Duration, f func() string) error {
	deadline := o.Now().Add(limit)
	for {
		why := f()
		if why == "" {
			return nil
		}
		if !o.Now().Before(deadline) || ctx.Err() != nil {
			return errors.New(why)
		}
		time.Sleep(o.Poll)
	}
}

// checkStandby: still BACKUP, and its overlay devices are up with their address (R-CLI-85).
func checkStandby(ctx context.Context, x *side, o Opts) error {
	if x.pending == "" {
		return nil
	}
	err := poll(ctx, o, o.Check, func() string {
		f, err := x.n.Facts(ctx)
		if err != nil {
			return "cannot read it: " + err.Error()
		}
		if roleState(f) != "BACKUP" {
			return "it is " + f.State + ", not BACKUP"
		}
		for _, p := range o.Paths {
			if len(f.Links["wgadm-"+p]) == 0 {
				return "wgadm-" + p + " is not up with its address"
			}
		}
		return ""
	})
	if err != nil {
		return fmt.Errorf("after the apply on the standby %s: %v; the active node was not touched", x.name, err)
	}
	o.Say("  pass %s is still BACKUP, its overlay is up", x.name)
	return nil
}

// checkActive: still MASTER, the standby still BACKUP (R-CLI-85).
func checkActive(ctx context.Context, x, standby *side, o Opts) error {
	if x.pending == "" {
		return nil
	}
	err := poll(ctx, o, o.Check, func() string {
		f, err := x.n.Facts(ctx)
		if err != nil {
			return "cannot read it: " + err.Error()
		}
		if f.State != "MASTER" {
			return "it is " + f.State + ", not MASTER"
		}
		sf, err := standby.n.Facts(ctx)
		if err != nil {
			return "cannot read the standby: " + err.Error()
		}
		if roleState(sf) != "BACKUP" {
			return "the standby is " + sf.State + ", not BACKUP"
		}
		return ""
	})
	if err != nil {
		return fmt.Errorf("after the apply on the active node %s: %v", x.name, err)
	}
	o.Say("  pass %s is still MASTER, %s still BACKUP", x.name, standby.name)
	return nil
}

// overlayChecks are the checks with both windows open (R-CLI-85): a handshake on each path on both nodes, then each node's call to the other's API with
// its new admin.peer. A failure is the channel's; differences between the nodes are returned as drift.
func overlayChecks(ctx context.Context, P, S *side, o Opts) ([]string, error) {
	err := poll(ctx, o, o.Settle, func() string {
		for _, x := range []*side{P, S} {
			f, err := x.n.Facts(ctx)
			if err != nil {
				return x.name + ": " + err.Error()
			}
			for _, p := range o.Paths {
				if f.Handshake["wgadm-"+p] == 0 {
					return "no WireGuard handshake on " + x.name + "'s wgadm-" + p
				}
			}
		}
		return ""
	})
	if err != nil {
		return nil, fmt.Errorf("the overlay does not come up: %v; both nodes are rolled back", err)
	}
	o.Say("  pass a WireGuard handshake on each overlay path, on both nodes")
	var drift []string
	var last error
	for _, x := range []*side{P, S} {
		var pr *ProbeResult
		perr := poll(ctx, o, o.Settle, func() string { // the peer's listener follows its document within 5 s (R-OVL-7)
			pr, last = x.n.Probe(ctx, x.doc)
			if last != nil {
				return last.Error()
			}
			return ""
		})
		if perr != nil {
			return nil, fmt.Errorf("%s cannot use the peer's API over the overlay: %v; both nodes are rolled back", x.name, perr)
		}
		o.Say("  pass %s reaches the peer's API over the overlay (pinned certificate, peer token)", x.name)
		if x == P {
			if !pr.InSync {
				drift = append(drift, "the shared sections differ between "+P.name+" and "+S.name)
			}
			for _, z := range pr.ZoneDiff {
				drift = append(drift, "zone "+z+" differs")
			}
			for _, k := range pr.KeysDiff {
				drift = append(drift, "tunnel key "+k+" (the confirm below makes the standby pull the primary's keys; a different private key is a conflict and is not written)")
			}
		}
	}
	return drift, nil
}

// keysPulled reports the secondary's key pull that the primary's confirm asks for (AL-HA-16 clears when it is ok).
func keysPulled(ctx context.Context, S *side, o Opts) {
	var got string
	_ = poll(ctx, o, o.Check, func() string {
		f, err := S.n.Facts(ctx)
		if err != nil {
			return err.Error()
		}
		got = f.KeysSync
		if got != "ok" {
			return "not yet"
		}
		return ""
	})
	if got == "ok" {
		o.Say("  pass %s pulled the primary's tunnel keys (the last key sync is ok)", S.name)
	} else {
		o.Say("  note: %s's last key sync is %q; dmzctl ha status there says why", S.name, got)
	}
}

// Undo removes admin from both documents (standby first, each under its window), then the live devices, the peer tokens and the token files (R-CLI-86).
func Undo(ctx context.Context, p, s Node, o Opts) error {
	o.defaults()
	P, S, err := preflight(ctx, p, s, o)
	if err != nil {
		return err
	}
	o.Say("\nremoving the admin overlay and admin.peer from both nodes: %s first, then %s, each under a %d-minute window; then the wgadm devices, the peer tokens and %s",
		standbyOf(P, S).name, activeOf(P, S).name, o.Window, TokenFile)
	if !o.Ask("Remove the admin overlay from both nodes?") {
		return errors.New("not confirmed: nothing was changed")
	}
	for _, x := range []*side{P, S} {
		b, err := config.ReplaceSections([]byte(x.f.Doc), []string{"admin"}, nil)
		if err != nil {
			return fmt.Errorf("%s: %v", x.name, err)
		}
		x.doc, x.same = string(b), strings.TrimSpace(x.f.Admin) == ""
	}
	first, second := standbyOf(P, S), activeOf(P, S)
	for _, x := range []*side{first, second} {
		if x.same {
			o.Say("\n%s has no admin section", x.name)
			continue
		}
		if err := applyOne(ctx, x, o, true); err != nil {
			rollbackAll(ctx, o, second, first)
			return err
		}
	}
	if err := checkActive(ctx, second, first, o); err != nil {
		rollbackAll(ctx, o, second, first)
		return err
	}
	for _, x := range []*side{first, second} {
		if x.pending == "" {
			continue
		}
		if err := x.n.Confirm(ctx, x.pending); err != nil {
			return fmt.Errorf("the confirm on %s failed: %v (its window rolls it back)", x.name, err)
		}
		o.Say("  confirmed on %s", x.name)
	}
	for _, x := range []struct {
		sd   *side
		peer string
	}{{first, other(first, P, S).name}, {second, other(second, P, S).name}} {
		if err := x.sd.n.Teardown(ctx, x.peer); err != nil {
			return fmt.Errorf("%s: %v", x.sd.name, err)
		}
		o.Say("  %s: the wgadm devices deleted, the peer tokens for %s revoked, %s removed (the overlay keys stay)", x.sd.name, x.peer, TokenFile)
	}
	return nil
}

func other(x, a, b *side) *side {
	if x == a {
		return b
	}
	return a
}
