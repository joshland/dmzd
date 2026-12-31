// SPDX-License-Identifier: GPL-2.0-only

package hapeer

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// events is the shared log of what the fake nodes were asked to do, in order.
type events struct{ l []string }

func (e *events) add(s string) { e.l = append(e.l, s) }

func (e *events) index(s string) int {
	for i, x := range e.l {
		if x == s {
			return i
		}
	}
	return -1
}

func (e *events) has(prefix string) bool {
	for _, x := range e.l {
		if strings.HasPrefix(x, prefix) {
			return true
		}
	}
	return false
}

// fakeNode is a node in memory: its document, its admin section once confirmed, its tokens, its VRRP state.
type fakeNode struct {
	ev       *events
	f        Facts
	issued   string // the hash of the peer token this node made for the other one
	peerPub  *Public
	applied  string // the document of the apply that waits
	tokens   int
	after    string       // the VRRP state after an apply ("" unchanged)
	probeErr error        // the overlay call fails
	probe    *ProbeResult // what the overlay call sees
	plan     func(doc string) *PlanResult
	teardown bool
}

func newFake(ev *events, name, role, state string) *fakeNode {
	return &fakeNode{ev: ev, f: Facts{Hostname: name, Version: "2.0.36", Role: role, State: state, Doc: "hostname: " + name + "\n", OwnLAN: map[string]string{"primary": "10.20.0.2", "secondary": "10.20.0.3"}[role],
		HAPeer: map[string]string{"primary": "192.168.255.2", "secondary": "192.168.255.1"}[role], Daemon: true, Converged: true, PairPub: "pub-" + name, WG: true, Links: map[string][]string{}, Handshake: map[string]int64{}}}
}

// pair makes two fakes that pin each other.
func pair(ev *events, pState, sState string) (*fakeNode, *fakeNode) {
	p, s := newFake(ev, "fw-a", "primary", pState), newFake(ev, "fw-b", "secondary", sState)
	p.f.PeerPin, s.f.PeerPin = s.f.PairPub, p.f.PairPub
	return p, s
}

func (n *fakeNode) Facts(context.Context) (*Facts, error) { f := n.f; return &f, nil }

func (n *fakeNode) Prepare(_ context.Context, r PrepareReq) (*Offer, error) {
	n.ev.add(n.f.Hostname + ": prepare")
	created := false
	if n.issued == "" || r.Keep != n.issued {
		n.tokens++
		n.issued = fmt.Sprintf("tok-%s-%d", n.f.Hostname, n.tokens)
		created = true
	}
	pub := Public{From: n.f.Hostname, WGKeys: map[string]string{"lan": "wgkey-" + n.f.Hostname + "-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="}, CertSHA256: strings.Repeat("ab", 32), TokenHash: n.issued}
	b, _ := json.Marshal(pub)
	return &Offer{Public: pub, Sealed: b, Created: created}, nil
}

func (n *fakeNode) Accept(_ context.Context, r AcceptReq) (*Public, error) {
	n.ev.add(n.f.Hostname + ": accept")
	var p Public
	if err := json.Unmarshal(r.Sealed, &p); err != nil {
		return nil, err
	}
	n.f.TokenHash, n.peerPub = p.TokenHash, &p
	return &p, nil
}

func (n *fakeNode) Plan(_ context.Context, doc string) (*PlanResult, error) {
	n.ev.add(n.f.Hostname + ": plan")
	if n.plan != nil {
		return n.plan(doc), nil
	}
	sec, _ := config.Sections([]byte(doc), []string{"admin"})
	if sameYAML(sec["admin"], n.f.Admin) {
		return &PlanResult{}, nil
	}
	files := []string{paths.NftFile, paths.NftHold}
	if sec["admin"] != "" || n.f.Admin != "" {
		files = append(files, overlayFiles([]string{"lan"})...)
	}
	if sec["admin"] == "" {
		return &PlanResult{Files: files[:2], Removed: files[2:]}, nil
	}
	return &PlanResult{Hash: "h", Files: files}, nil
}

func (n *fakeNode) Apply(_ context.Context, r ApplyReq) (string, error) {
	n.ev.add(n.f.Hostname + ": apply")
	n.applied, n.f.Pending = r.Doc, "id-"+n.f.Hostname
	if strings.Contains(r.Doc, "admin:") {
		n.f.Links["wgadm-lan"] = []string{"fd00::1"}
		n.f.Handshake["wgadm-lan"] = 1
	}
	if n.after != "" {
		n.f.State = n.after
	}
	return n.f.Pending, nil
}

func (n *fakeNode) Confirm(_ context.Context, id string) error {
	n.ev.add(n.f.Hostname + ": confirm")
	if id != n.f.Pending {
		return errors.New("not the pending apply")
	}
	n.f.Doc, n.f.Pending = n.applied, ""
	sec, _ := config.Sections([]byte(n.f.Doc), []string{"admin"})
	n.f.Admin = sec["admin"]
	if n.f.Role == "secondary" {
		n.f.KeysSync = "ok"
	}
	return nil
}

func (n *fakeNode) Rollback(context.Context) error {
	n.ev.add(n.f.Hostname + ": rollback")
	n.f.Pending, n.applied = "", ""
	return nil
}

func (n *fakeNode) Probe(_ context.Context, doc string) (*ProbeResult, error) {
	n.ev.add(n.f.Hostname + ": probe")
	if n.probeErr != nil {
		return nil, n.probeErr
	}
	if n.probe != nil {
		return n.probe, nil
	}
	return &ProbeResult{InSync: true}, nil
}

func (n *fakeNode) Revoke(_ context.Context, r RevokeReq) (int, error) {
	n.ev.add(n.f.Hostname + ": revoke")
	return 0, nil
}

func (n *fakeNode) Teardown(_ context.Context, peer string) error {
	n.ev.add(n.f.Hostname + ": teardown " + peer)
	n.teardown, n.f.Links, n.f.TokenHash = true, map[string][]string{}, ""
	return nil
}

func (n *fakeNode) Doctor(context.Context) (*DoctorResult, error) {
	n.ev.add(n.f.Hostname + ": doctor")
	return &DoctorResult{Text: "ok"}, nil
}

func (n *fakeNode) Journal(context.Context) error { n.ev.add(n.f.Hostname + ": journal"); return nil }

// fastOpts are options for the tests: no waiting, a fixed random source.
func fastOpts(out *strings.Builder) Opts {
	k := 0
	return Opts{Window: 10, Poll: time.Millisecond, Settle: 30 * time.Millisecond, Check: 30 * time.Millisecond,
		Say: func(f string, a ...any) { fmt.Fprintf(out, f+"\n", a...) },
		Rand: func(b []byte) (int, error) {
			for i := range b {
				b[i] = byte(0x11*(i+1) + k)
			}
			k++
			return len(b), nil
		}}
}

func TestPreflight_RCLI84_RefusesOnTheSecondary(t *testing.T) {
	for _, tc := range []struct {
		name, pRole, sRole, want string
	}{
		{"run on the secondary", "secondary", "primary", "run it on the primary"},
		{"not a pair", "", "secondary", "not part of a pair"},
		{"the other is no secondary", "primary", "primary", "is not the secondary"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &events{}
			p, s := pair(ev, "MASTER", "BACKUP")
			p.f.Role, s.f.Role = tc.pRole, tc.sRole
			var out strings.Builder
			_, err := Link(context.Background(), p, s, fastOpts(&out))
			if err == nil || !strings.Contains(err.Error(), tc.want) || ev.has("fw-") {
				t.Errorf("err %v, events %v; want a refusal with %q before anything is asked", err, ev.l, tc.want)
			}
		})
	}
}

// refusal runs Link on a pair changed by mod and checks it is refused with want before any node is asked for anything but its facts.
func refusal(t *testing.T, mod func(p, s *fakeNode), want string) {
	t.Helper()
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	mod(p, s)
	var out strings.Builder
	_, err := Link(context.Background(), p, s, fastOpts(&out))
	if err == nil || !strings.Contains(err.Error(), want) || len(ev.l) > 0 {
		t.Errorf("err %v, events %v; want a refusal with %q and nothing done", err, ev.l, want)
	}
}

func TestPreflight_RCLI84_RefusesWithoutMatchingPairPins(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(p, s *fakeNode)
	}{
		{"no pin here", func(p, _ *fakeNode) { p.f.PeerPin = "" }},
		{"no pair key there", func(_, s *fakeNode) { s.f.PairPub = "" }},
		{"pinned another key", func(p, _ *fakeNode) { p.f.PeerPin = "pub-stranger" }},
		{"the secondary pins another", func(_, s *fakeNode) { s.f.PeerPin = "pub-stranger" }},
	} {
		t.Run(tc.name, func(t *testing.T) { refusal(t, tc.mod, "dmzctl ha pair on both consoles first") })
	}
}

func TestPreflight_RCLI84_RefusesAPendingApply(t *testing.T) {
	refusal(t, func(_, s *fakeNode) { s.f.Pending = "other-run" }, "waits for its confirm")
	refusal(t, func(p, _ *fakeNode) { p.f.Pending = "other-run" }, "never confirms another run's apply")
}

func TestPreflight_RCLI84_VersionsMustMatch(t *testing.T) {
	refusal(t, func(_, s *fakeNode) { s.f.Version = "2.0.35" }, "upgrade the older node first")
}

func TestPreflight_RCLI84_RefusesAnUnconvergedNode(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(p, s *fakeNode)
		want string
	}{
		{"unconverged", func(_, s *fakeNode) { s.f.Converged, s.f.Reasons = false, []string{"kea is not active"} }, "kea is not active"},
		{"no daemon", func(p, _ *fakeNode) { p.f.Daemon = false }, "daemon does not run"},
		{"fault", func(_, s *fakeNode) { s.f.State = "FAULT" }, "FAULT"},
		{"held and both held", func(p, s *fakeNode) { p.f.State, p.f.Held, s.f.State, s.f.Held = "FAULT", true, "FAULT", true }, "one node MASTER and the other BACKUP"},
		{"both master", func(_, s *fakeNode) { s.f.State = "MASTER" }, "one node MASTER and the other BACKUP"},
		{"maintenance", func(_, s *fakeNode) { s.f.Maint = true }, "maintenance"},
		{"no wg", func(_, s *fakeNode) { s.f.WG = false }, "wireguard-tools"},
		{"invalid document", func(_, s *fakeNode) { s.f.DocErr = "lan: missing" }, "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) { refusal(t, tc.mod, tc.want) })
	}
}

func TestGuard_RCLI84_RefusesAPlanBeyondTheOverlayFiles(t *testing.T) {
	ok := []string{paths.NftFile, paths.NftHold, "/etc/systemd/network/06-dmz-wgadm-lan.netdev", "/etc/systemd/network/26-dmz-wgadm-lan.network"}
	for _, tc := range []struct {
		name string
		pr   PlanResult
		undo bool
		want string // "" = allowed
	}{
		{"the overlay and the rulesets", PlanResult{Files: ok}, false, ""},
		{"the LAN network file", PlanResult{Files: append(ok[:2:2], "/etc/systemd/network/10-dmz-lan.network")}, false, "10-dmz-lan.network"},
		{"keepalived", PlanResult{Files: []string{"/etc/keepalived/keepalived.conf"}}, false, "keepalived.conf"},
		{"a package", PlanResult{Files: ok, Packages: []string{"wireguard-tools"}}, false, "package wireguard-tools"},
		{"a unit", PlanResult{Services: []string{"restart kea-dhcp4"}}, false, "unit restart kea-dhcp4"},
		{"a link drop", PlanResult{Drops: []string{"lan1"}}, false, "link drop lan1"},
		{"a removal on setup", PlanResult{Removed: ok[2:]}, false, "removes"},
		{"the overlay removed on undo", PlanResult{Files: ok[:2], Removed: ok[2:]}, true, ""},
		{"something else removed on undo", PlanResult{Removed: []string{"/etc/kea/kea-dhcp4.conf"}}, true, "removes /etc/kea"},
		{"a failing plan", PlanResult{Error: "the HA secret is missing"}, false, "the plan fails"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := guard("fw-b", &tc.pr, tc.undo)
			switch {
			case tc.want == "" && err != nil:
				t.Errorf("refused: %v", err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err %v, want it to name %q", err, tc.want)
			}
		})
	}
}

func TestSection_RCLI84_PrefixPortPathsEndpoints(t *testing.T) {
	var out strings.Builder
	o := fastOpts(&out)
	o.defaults()
	mk := func() (*Facts, *Facts) {
		ev := &events{}
		p, s := pair(ev, "MASTER", "BACKUP")
		return &p.f, &s.f
	}
	t.Run("a fresh prefix avoids the documents' IPv6 networks", func(t *testing.T) {
		pf, sf := mk()
		pf.V6 = []string{"fd11:2233:4455::/48"} // the first candidate of the fixed random source
		sp, err := decide(pf, sf, o)
		if err != nil || sp.prefix.String() == "fd11:2233:4455::/64" || sp.prefix.Bits() != 64 || sp.prefix.Addr().As16()[0] != 0xfd || sp.port != DefaultPort {
			t.Errorf("%+v %v", sp, err)
		}
	})
	t.Run("an existing prefix and port are kept", func(t *testing.T) {
		pf, sf := mk()
		sf.Admin = "enabled: true\nprefix: fd5a:1c2d:3e4f::/64\nport: 51910\n"
		sp, err := decide(pf, sf, o)
		if err != nil || sp.prefix.String() != "fd5a:1c2d:3e4f::/64" || sp.port != 51910 {
			t.Errorf("%+v %v", sp, err)
		}
	})
	t.Run("two different prefixes are refused", func(t *testing.T) {
		pf, sf := mk()
		pf.Admin, sf.Admin = "prefix: fd5a:1c2d:3e4f::/64\n", "prefix: fd5a:1c2d:3e40::/64\n"
		if _, err := decide(pf, sf, o); err == nil || !strings.Contains(err.Error(), "different admin prefixes") {
			t.Errorf("%v", err)
		}
	})
	t.Run("a port in use moves to the next free pair", func(t *testing.T) {
		pf, sf := mk()
		pf.UDPPorts, sf.UDPPorts = []int64{51901}, []int64{51902}
		if sp, err := decide(pf, sf, o); err != nil || sp.port != 51904 {
			t.Errorf("%+v %v", sp, err)
		}
	})
	t.Run("the section validates, names the peer's own LAN address and never api_port", func(t *testing.T) {
		b, err := os.ReadFile("../../../reference/examples/gateway-ha-vpn.yml")
		if err != nil {
			t.Fatal(err)
		}
		sp := &sectionPlan{prefix: mustPrefix("fd5a:1c2d:3e4f::/64"), port: 51902, paths: []string{"lan", "ha"}}
		k := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE="
		peer := &Public{From: "fw-b", WGKeys: map[string]string{"lan": k, "ha": k}, CertSHA256: strings.Repeat("0f", 32)}
		text, err := sp.section(peer, "10.20.0.3", "192.168.255.2")
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"port: 51902", "paths: [lan, ha]", "lan: 10.20.0.3", "ha: 192.168.255.2", "api_token_file: " + TokenFile, "api_cert_sha256: " + peer.CertSHA256,
			"public_key: " + k} {
			if !strings.Contains(text, want) {
				t.Errorf("the section lacks %q:\n%s", want, text)
			}
		}
		if strings.Contains(text, "api_port") {
			t.Errorf("api_port written:\n%s", text)
		}
		doc, err := config.ReplaceSections(append([]byte("schema_version: 2\n"), b...), []string{"admin"}, map[string]string{"admin": text})
		if err != nil {
			t.Fatal(err)
		}
		v, err := config.Parse(doc)
		if err != nil {
			t.Fatal(err)
		}
		if errs := validate.Validate(v); len(errs) > 0 {
			t.Errorf("the document with the section is invalid: %v", errs)
		}
	})
}

// TestDecide_RCLI84_AcceptsLanAndHa is report-79 (Q-OVL-1): with one overlay key per node, --paths lan,ha is accepted; the ha path needs each node's
// ha.peer as an IPv4 address (its endpoint), and a peer that sends a different key per path (a dmzd from before Q-OVL-1) is refused, not half-linked.
func TestDecide_RCLI84_AcceptsLanAndHa(t *testing.T) {
	var out strings.Builder
	o := fastOpts(&out)
	o.defaults()
	o.Paths = []string{"lan", "ha"}
	mk := func() (*Facts, *Facts) {
		p, s := pair(&events{}, "MASTER", "BACKUP")
		return &p.f, &s.f
	}
	for _, tc := range []struct {
		name string
		edit func(pf, sf *Facts)
		want string // "" accepted
	}{
		{"lan and ha", nil, ""},
		{"ha.peer is link-local", func(pf, sf *Facts) { sf.HAPeer = "fe80::1" }, "the ha path needs the peer's IPv4 address on the HA link"},
		{"no ha.peer", func(pf, sf *Facts) { pf.HAPeer = "" }, "the ha path needs"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pf, sf := mk()
			if tc.edit != nil {
				tc.edit(pf, sf)
			}
			sp, err := decide(pf, sf, o)
			switch {
			case tc.want == "" && (err != nil || strings.Join(sp.paths, ",") != "lan,ha"):
				t.Errorf("%+v %v", sp, err)
			case tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)):
				t.Errorf("err %v, want %q", err, tc.want)
			}
		})
	}
	sp := &sectionPlan{prefix: mustPrefix("fd5a:1c2d:3e4f::/64"), port: DefaultPort, paths: []string{"lan", "ha"}}
	old := &Public{From: "fw-b", WGKeys: map[string]string{"lan": "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE=", "ha": "ZbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/AbCdE="}}
	if _, err := sp.section(old, "10.20.0.3", "192.168.255.2"); err == nil || !strings.Contains(err.Error(), "a different overlay key for each path") {
		t.Errorf("per-path keys of an older peer: %v", err)
	}
}

func TestOrder_RCLI85_BackupFirstByLiveState(t *testing.T) {
	for _, tc := range []struct {
		pState, sState, first, second string
	}{
		{"MASTER", "BACKUP", "fw-b", "fw-a"},
		{"BACKUP", "MASTER", "fw-a", "fw-b"}, // after a failover the primary is the standby: it goes first
	} {
		t.Run(tc.pState, func(t *testing.T) {
			ev := &events{}
			p, s := pair(ev, tc.pState, tc.sState)
			var out strings.Builder
			if _, err := Link(context.Background(), p, s, fastOpts(&out)); err != nil {
				t.Fatalf("%v\n%s", err, out.String())
			}
			if a, b := ev.index(tc.first+": apply"), ev.index(tc.second+": apply"); a < 0 || b < 0 || a > b {
				t.Errorf("applied %s at %d and %s at %d: %v", tc.first, a, tc.second, b, ev.l)
			}
			if a, b := ev.index(tc.first+": confirm"), ev.index(tc.second+": confirm"); a < 0 || b < 0 || a > b {
				t.Errorf("confirmed %s at %d and %s at %d: %v", tc.first, a, tc.second, b, ev.l)
			}
		})
	}
}

func TestOrder_RCLI85_ConfirmOnlyAfterOverlayChecks(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	var out strings.Builder
	res, err := Link(context.Background(), p, s, fastOpts(&out))
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	lastProbe := -1
	for i, e := range ev.l {
		if strings.HasSuffix(e, ": probe") {
			lastProbe = i
		}
	}
	for _, n := range []string{"fw-a", "fw-b"} {
		if c := ev.index(n + ": confirm"); c < lastProbe || c < 0 {
			t.Errorf("%s confirmed at %d, before the overlay checks ended at %d: %v", n, c, lastProbe, ev.l)
		}
		if ev.index(n+": prepare") > ev.index(n+": apply") {
			t.Errorf("%s applied before the exchange: %v", n, ev.l)
		}
	}
	if !strings.Contains(p.f.Admin, "lan: 10.20.0.3") || !strings.Contains(s.f.Admin, "lan: 10.20.0.2") {
		t.Errorf("each node's endpoint is the other's own LAN address:\n%s\n%s", p.f.Admin, s.f.Admin)
	}
	if res.Tokens != 2 || len(res.Applied) != 2 || ev.index("fw-a: doctor") < 0 || ev.index("fw-b: doctor") < 0 {
		t.Errorf("result %+v, events %v", res, ev.l)
	}
}

func TestFailure_RCLI85_StandbyFailureLeavesThePrimaryUntouched(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	s.after = "FAULT"
	var out strings.Builder
	_, err := Link(context.Background(), p, s, fastOpts(&out))
	if err == nil || !strings.Contains(err.Error(), "the active node was not touched") {
		t.Fatalf("err %v", err)
	}
	if ev.index("fw-b: rollback") < 0 || ev.has("fw-a: plan") || ev.has("fw-a: apply") || ev.has("fw-b: confirm") {
		t.Errorf("the standby must be rolled back and the active node never planned or applied: %v", ev.l)
	}
}

func TestFailure_RCLI85_ChannelFailureRollsBackBoth(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(p, s *fakeNode)
	}{
		{"the peer's API refuses the token", func(p, _ *fakeNode) { p.probeErr = errors.New("the peer answered 401: unknown token") }},
		{"the secondary cannot reach the primary", func(_, s *fakeNode) { s.probeErr = errors.New("the peer is unreachable") }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ev := &events{}
			p, s := pair(ev, "MASTER", "BACKUP")
			tc.mod(p, s)
			var out strings.Builder
			_, err := Link(context.Background(), p, s, fastOpts(&out))
			if err == nil || !strings.Contains(err.Error(), "rolled back") {
				t.Fatalf("err %v", err)
			}
			a, b := ev.index("fw-a: rollback"), ev.index("fw-b: rollback")
			if a < 0 || b < 0 || a > b || ev.has("fw-a: confirm") || ev.has("fw-b: confirm") {
				t.Errorf("both must roll back, the active node first, and nothing confirmed: %v", ev.l)
			}
		})
	}
}

func TestDrift_RCLI85_ReportedNeverPushed(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	p.probe = &ProbeResult{InSync: false, ZoneDiff: []string{"lan to_local"}, KeysDiff: []string{"wg0 (only here)"}}
	var out strings.Builder
	res, err := Link(context.Background(), p, s, fastOpts(&out))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Drift) != 3 || !strings.Contains(out.String(), "push from the primary (Q-HA-38); nothing was pushed") {
		t.Errorf("drift %v\n%s", res.Drift, out.String())
	}
	if ev.index("fw-a: confirm") < 0 || ev.index("fw-b: confirm") < 0 {
		t.Errorf("drift does not stop the link: %v", ev.l)
	}
}

func TestIdempotent_RCLI86_SecondRunChangesNothing(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	var out strings.Builder
	if _, err := Link(context.Background(), p, s, fastOpts(&out)); err != nil {
		t.Fatal(err)
	}
	ev.l = nil
	out.Reset()
	res, err := Link(context.Background(), p, s, fastOpts(&out))
	if err != nil {
		t.Fatal(err)
	}
	if res.Tokens != 0 || len(res.Applied) != 0 || ev.has("fw-a: plan") || ev.has("fw-b: plan") || ev.has("fw-a: apply") || ev.has("fw-b: apply") {
		t.Errorf("a second run must make no token and no apply: %+v %v", res, ev.l)
	}
	if ev.index("fw-a: probe") < 0 || ev.index("fw-b: doctor") < 0 || !strings.Contains(out.String(), "nothing to do") {
		t.Errorf("a second run still checks: %v\n%s", ev.l, out.String())
	}
}

func TestResume_RCLI86_HalfConfirmedFinishes(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	var out strings.Builder
	if _, err := Link(context.Background(), p, s, fastOpts(&out)); err != nil {
		t.Fatal(err)
	}
	// the run stopped between the two confirms: the active node lost its change (rolled back by its window)
	p.f.Admin, p.f.Doc = "", "hostname: fw-a\n"
	ev.l = nil
	res, err := Link(context.Background(), p, s, fastOpts(&out))
	if err != nil {
		t.Fatal(err)
	}
	if ev.has("fw-b: apply") || ev.index("fw-a: apply") < 0 || ev.index("fw-a: confirm") < 0 || res.Tokens != 0 {
		t.Errorf("only the node without the section is applied, with the tokens kept: %+v %v", res, ev.l)
	}
}

func TestUndo_RCLI86_RemovesSectionTokensAndDevice(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "MASTER", "BACKUP")
	var out strings.Builder
	if _, err := Link(context.Background(), p, s, fastOpts(&out)); err != nil {
		t.Fatal(err)
	}
	ev.l = nil
	if err := Undo(context.Background(), p, s, fastOpts(&out)); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if p.f.Admin != "" || s.f.Admin != "" || strings.Contains(p.f.Doc, "admin") || strings.Contains(s.f.Doc, "admin") {
		t.Errorf("admin is still there:\n%s\n%s", p.f.Doc, s.f.Doc)
	}
	if a, b := ev.index("fw-b: apply"), ev.index("fw-a: apply"); a < 0 || b < 0 || a > b {
		t.Errorf("the standby first: %v", ev.l)
	}
	if ev.index("fw-a: teardown fw-b") < ev.index("fw-a: confirm") || ev.index("fw-b: teardown fw-a") < ev.index("fw-b: confirm") || !p.teardown || !s.teardown {
		t.Errorf("devices and tokens go after the confirms: %v", ev.l)
	}
}

func mustPrefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// TestPreflight_RCLI84_AHeldNodeIsTheStandby (field, 2026-12-31): the primary held for its takeover (`dmzctl ha hold on`, FAULT on purpose)
// beside the active secondary is set up like a standby, with a note that the hold stays; a FAULT that is not a hold is still refused.
func TestPreflight_RCLI84_AHeldNodeIsTheStandby(t *testing.T) {
	ev := &events{}
	p, s := pair(ev, "FAULT", "MASTER")
	p.f.Held = true
	var out strings.Builder
	if _, err := Link(context.Background(), p, s, fastOpts(&out)); err != nil {
		t.Fatalf("a held primary beside the active secondary: %v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "fw-a is held (dmzctl ha hold)") {
		t.Errorf("no note of the hold:\n%s", out.String())
	}
	refusal(t, func(p, s *fakeNode) { p.f.State, s.f.State = "FAULT", "MASTER" }, "is in FAULT: fix the pair first")
}
