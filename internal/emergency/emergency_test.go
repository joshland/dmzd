// SPDX-License-Identifier: GPL-2.0-only

package emergency

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func TestValidate_RCLI58_Refusals(t *testing.T) {
	ok := Request{Iface: "eth0", Address: "203.0.113.5", From: Nets{"198.51.100.0/24"}}
	cases := []struct {
		name string
		mod  func(*Request)
		want string // "" = accepted
	}{
		{"good", func(*Request) {}, ""},
		{"good v6", func(r *Request) { r.Address, r.From = "2001:db8::5", Nets{"2001:db8:1::/48"} }, ""},
		{"wildcard v4", func(r *Request) { r.Address = "0.0.0.0" }, "wildcard"},
		{"wildcard v6", func(r *Request) { r.Address = "::" }, "wildcard"},
		{"a name", func(r *Request) { r.Address = "fw.example.com" }, "not a name"},
		{"missing from", func(r *Request) { r.From = nil }, "--from is required"},
		{"match-all v4", func(r *Request) { r.From = Nets{"0.0.0.0/0"} }, "every address"},
		{"match-all v6", func(r *Request) { r.Address, r.From = "2001:db8::5", Nets{"::/0"} }, "every address"},
		{"from is a name", func(r *Request) { r.From = Nets{"office"} }, "CIDR"},
		{"family mismatch", func(r *Request) { r.From = Nets{"2001:db8::/32"} }, "same family"},
		{"bad iface", func(r *Request) { r.Iface = "eth0; rm" }, "interface name"},
		{"one of several from is match-all", func(r *Request) { r.From = Nets{"198.51.100.0/24", "0.0.0.0/0"} }, "every address"},
		{"one of several from is of the other family", func(r *Request) { r.From = Nets{"198.51.100.0/24", "2001:db8::/32"} }, "same family"},
		{"several from", func(r *Request) { r.From = Nets{"198.51.100.0/24", "192.0.2.0/24"} }, ""},
		{"empty iface", func(r *Request) { r.Iface = "" }, "--iface"},
		{"too long iface", func(r *Request) { r.Iface = "abcdefghijklmnop" }, "interface name"},
		{"over the maximum", func(r *Request) { r.Seconds = 61 * 60 }, "maximum"},
		{"at the maximum", func(r *Request) { r.Seconds = 60 * 60 }, ""},
		{"negative", func(r *Request) { r.Seconds = -5 }, "positive"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := ok
			c.mod(&r)
			got, err := Validate(r)
			switch {
			case c.want == "" && err != nil:
				t.Fatalf("refused: %v", err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("err = %v, want it to contain %q", err, c.want)
			case c.want == "" && r.Seconds == 0 && got.Seconds != DefaultSeconds:
				t.Fatalf("default duration = %d, want %d", got.Seconds, DefaultSeconds)
			}
		})
	}
	if DefaultSeconds != 30*60 || MaxSeconds != 60*60 {
		t.Fatalf("default %d max %d", DefaultSeconds, MaxSeconds)
	}
}

func TestParseDuration_RCLI58(t *testing.T) {
	for in, want := range map[string]int{"": 0, "10m": 600, "90s": 90, "1h": 3600} {
		got, err := ParseFor(in)
		if err != nil || got != want {
			t.Errorf("ParseFor(%q) = %d, %v; want %d", in, got, err, want)
		}
	}
	if _, err := ParseFor("soon"); err == nil {
		t.Error("ParseFor(soon) must fail")
	}
}

type rig struct {
	m         *Manager
	run       *apply.FakeRunner
	clk       *apply.FakeClock
	served    []string
	stops     int
	minted    int
	revoke    int
	failServe error
	dir       string
}

func newRig(t *testing.T) *rig {
	r := &rig{run: &apply.FakeRunner{}, clk: apply.NewFakeClock(time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)), dir: t.TempDir()}
	r.run.On(`^ip -o addr show dev eth0`, apply.Result{Stdout: "2: eth0    inet 203.0.113.2/29 scope global eth0\n"})
	r.run.On(`^ip -j addr show dev eth0`, ipJ("203.0.113.2"))
	r.run.On(`^nft --echo --handle insert rule`, apply.Result{Stdout: "insert rule inet dmz input iifname \"eth0\" tcp dport 8443 accept comment \"dmzd-emergency\" # handle 42\n"})
	r.run.On(`^nft -a list chain inet dmz input`, apply.Result{Stdout: "chain input {\n  iifname \"eth0\" ip saddr 198.51.100.0/24 tcp dport 8443 accept comment \"dmzd-emergency\" # handle 42\n}\n"})
	r.m = &Manager{
		Run: r.run, Now: r.clk.Now, Path: filepath.Join(r.dir, "emergency.json"), Port: 8443,
		Mint:   func() (string, error) { r.minted++; return "dmzt_secret", nil },
		Revoke: func() { r.revoke++ },
		Serve: func(addr string) (func(), error) {
			if r.failServe != nil {
				return nil, r.failServe
			}
			r.served = append(r.served, addr)
			return func() { r.stops++ }, nil
		},
	}
	return r
}

var req = Request{Iface: "eth0", Address: "203.0.113.5", From: Nets{"198.51.100.0/24"}, Seconds: 600}

// R-CLI-58: one temporary rule admitting only --from to the port on the interface; the address is added; the listener binds ADDR:port.
func TestStart_RCLI58_RuleAddressListener(t *testing.T) {
	r := newRig(t)
	st, tok, err := r.m.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "dmzt_secret" || !st.Open || st.Port != 8443 {
		t.Fatalf("status %+v token %q", st, tok)
	}
	if got := r.run.Ran("ip addr add 203.0.113.5/32 dev eth0"); len(got) != 1 {
		t.Errorf("address add: %v", r.run.Log)
	}
	rule := r.run.Ran("insert rule")
	if len(rule) != 1 || !strings.Contains(rule[0], "iifname eth0 ip saddr 198.51.100.0/24 tcp dport 8443 accept") {
		t.Errorf("rule: %v", rule)
	}
	if len(r.served) != 1 || r.served[0] != "203.0.113.5:8443" {
		t.Errorf("served %v", r.served)
	}
	if st.SecondsLeft != 600 {
		t.Errorf("left %d", st.SecondsLeft)
	}
}

// R-SEC-45: the token never reaches the state file, the status or the commands run.
func TestStart_RSEC45_TokenIsNeverKept(t *testing.T) {
	r := newRig(t)
	st, _, err := r.m.Start(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(r.m.Path)
	sj, _ := json.Marshal(st)
	all := string(b) + string(sj) + strings.Join(r.run.Log, "\n")
	if strings.Contains(all, "dmzt_secret") {
		t.Errorf("the token leaked: %s", all)
	}
	if r.minted != 1 {
		t.Errorf("minted %d", r.minted)
	}
}

func TestStart_RCLI58_AddressAlreadyThereIsNotAddedNorRemoved(t *testing.T) {
	r := newRig(t)
	r.run.On(`^ip -j addr show dev eth0`, ipJ("203.0.113.5"))
	if _, _, err := r.m.Start(context.Background(), req); err != nil {
		t.Fatal(err)
	}
	if len(r.run.Ran("ip addr add")) != 0 {
		t.Errorf("added an address that was there: %v", r.run.Log)
	}
	if err := r.m.Stop(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(r.run.Ran("ip addr del")) != 0 {
		t.Errorf("removed an address it did not add: %v", r.run.Log)
	}
}

// R-CLI-58: removed at off, at expiry, and nothing is left; a second listen-on is refused with the first one's state.
func TestStop_RCLI58_OffAndExpiryRevertEverything(t *testing.T) {
	for _, how := range []string{"off", "expiry"} {
		t.Run(how, func(t *testing.T) {
			r := newRig(t)
			if _, _, err := r.m.Start(context.Background(), req); err != nil {
				t.Fatal(err)
			}
			if _, _, err := r.m.Start(context.Background(), req); err == nil || !strings.Contains(err.Error(), "already open") {
				t.Errorf("second start: %v", err)
			}
			if how == "off" {
				_ = r.m.Stop(context.Background())
			} else {
				r.clk.Advance(599 * time.Second)
				r.m.Tick(context.Background())
				if !r.m.Status().Open {
					t.Fatal("closed early")
				}
				r.clk.Advance(2 * time.Second)
				r.m.Tick(context.Background())
			}
			if r.m.Status().Open || r.stops != 1 || r.revoke < 1 {
				t.Errorf("open=%v stops=%d revoke=%d", r.m.Status().Open, r.stops, r.revoke)
			}
			if len(r.run.Ran("delete rule inet dmz input handle 42")) != 1 {
				t.Errorf("rule not deleted: %v", r.run.Log)
			}
			if _, err := os.Stat(r.m.Path); !os.IsNotExist(err) {
				t.Errorf("state file left: %v", err)
			}
		})
	}
}

func TestStop_RCLI58_RemovesTheAddressItAdded(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	_ = r.m.Stop(context.Background())
	if len(r.run.Ran("ip addr del 203.0.113.5/32 dev eth0")) != 1 {
		t.Errorf("%v", r.run.Log)
	}
}

// R-CLI-58 failure behaviour: a step that fails leaves nothing behind and names the step.
func TestStart_RCLI58_FailureLeavesNothing(t *testing.T) {
	cases := []struct {
		name, step string
		setup      func(*rig)
	}{
		{"address", "add the address", func(r *rig) { r.run.On(`^ip addr add`, apply.Result{Code: 2, Stderr: "boom"}) }},
		{"rule", "insert the firewall rule", func(r *rig) { r.run.On(`^nft --echo`, apply.Result{Code: 1, Stderr: "no table"}) }},
		{"bind", "bind the listener", func(r *rig) { r.failServe = errors.New("address in use") }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			_, _, err := r.m.Start(context.Background(), req)
			if err == nil || !strings.Contains(err.Error(), c.step) {
				t.Fatalf("err = %v, want step %q", err, c.step)
			}
			if r.m.Status().Open {
				t.Error("open after failure")
			}
			if _, e := os.Stat(r.m.Path); !os.IsNotExist(e) {
				t.Error("state left")
			}
			if c.name != "address" && len(r.run.Ran("ip addr del")) != 1 {
				t.Errorf("address not undone: %v", r.run.Log)
			}
			if c.name == "bind" && len(r.run.Ran("delete rule")) != 1 {
				t.Errorf("rule not undone: %v", r.run.Log)
			}
		})
	}
}

// restarted is a new daemon on the same state file, as after a crash; its clock is the old start advanced by after.
func restarted(t *testing.T, r *rig, after time.Duration) (*rig, *[]string) {
	t.Helper()
	r2 := newRig(t)
	r2.m.Path = r.m.Path
	r2.clk.Advance(after)
	var logs []string
	r2.m.Log = func(s string) { logs = append(logs, s) }
	return r2, &logs
}

// R-CLI-58: after the expiry has passed, a restart removes everything (rule, address, token, state) and says why.
func TestRecover_RCLI58_RemovesAnExpiredOrphan(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2, logs := restarted(t, r, 11*time.Minute)
	r2.m.Recover(context.Background())
	if len(r2.run.Ran("delete rule inet dmz input handle 42")) != 1 || len(r2.run.Ran("ip addr del 203.0.113.5/32 dev eth0")) != 1 || r2.revoke != 1 {
		t.Errorf("log %v revoke %d", r2.run.Log, r2.revoke)
	}
	if _, err := os.Stat(r.m.Path); !os.IsNotExist(err) {
		t.Error("state left")
	}
	if len(r2.served) != 0 || r2.m.Status().Open || len(*logs) != 1 || !strings.Contains((*logs)[0], "expired") {
		t.Errorf("served %v open %v logs %v", r2.served, r2.m.Status().Open, *logs)
	}
	r2.m.Recover(context.Background()) // nothing to do twice
}

// R-CLI-58: a restart with time left re-establishes the listener on the same address and port, keeps the token (no mint, no revoke) and the expiry, and
// leaves one rule.
func TestRecover_RCLI58_ReestablishesForTheTimeLeft(t *testing.T) {
	r := newRig(t)
	st0, _, _ := r.m.Start(context.Background(), req)
	r2, logs := restarted(t, r, 4*time.Minute)
	// the daemon is gone but the rule and the address are still in the kernel
	r2.run.On(`^ip -o addr show dev eth0`, apply.Result{Stdout: "2: eth0    inet 203.0.113.5/32 scope global eth0\n"})
	r2.m.Recover(context.Background())
	if len(r2.served) != 1 || r2.served[0] != "203.0.113.5:8443" {
		t.Fatalf("served %v", r2.served)
	}
	st := r2.m.Status()
	if !st.Open || !st.Expires.Equal(st0.Expires) || st.SecondsLeft != 360 || st.Address != "203.0.113.5" || st.Port != 8443 {
		t.Errorf("status %+v, want expiry %v", st, st0.Expires)
	}
	if r2.minted != 0 || r2.revoke != 0 {
		t.Errorf("minted %d revoked %d: the old token must stay", r2.minted, r2.revoke)
	}
	if len(r2.run.Ran("insert rule")) != 0 || len(r2.run.Ran("ip addr add")) != 0 || len(r2.run.Ran("delete")) != 0 {
		t.Errorf("a rule still there is not inserted again: %v", r2.run.Log)
	}
	// the address dmzd added is still recorded, so the end of the time removes it
	_ = r2.m.Stop(context.Background())
	if len(r2.run.Ran("ip addr del 203.0.113.5/32 dev eth0")) != 1 || len(r2.run.Ran("delete rule inet dmz input handle 42")) != 1 || r2.stops != 1 {
		t.Errorf("end: %v stops %d", r2.run.Log, r2.stops)
	}
	if strings.Contains(strings.Join(*logs, "\n")+strings.Join(r2.run.Log, "\n"), "dmzt_secret") {
		t.Error("the token leaked")
	}
}

// R-CLI-58: the rule is gone from the live table: it is inserted once; the address that was lost is added again because dmzd had added it.
func TestRecover_RCLI58_ReinsertsAMissingRuleAndAddress(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2, _ := restarted(t, r, time.Minute)
	r2.run.On(`^nft -a list chain inet dmz input`, apply.Result{Stdout: "chain input {\n}\n"})
	r2.run.On(`^nft --echo --handle insert rule`, apply.Result{Stdout: "# handle 90\n"})
	r2.m.Recover(context.Background())
	if len(r2.run.Ran("insert rule")) != 1 || len(r2.run.Ran("ip addr add 203.0.113.5/32 dev eth0")) != 1 || len(r2.served) != 1 {
		t.Fatalf("log %v served %v", r2.run.Log, r2.served)
	}
}

// R-CLI-58: an interface that is gone cannot be restored: everything is removed and the reason is logged.
func TestRecover_RCLI58_UnrestorableInterfaceCleansUp(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2, logs := restarted(t, r, time.Minute)
	r2.run.On(`^ip -o addr show dev eth0`, apply.Result{Stderr: "Device \"eth0\" does not exist.", Err: errors.New("exit 1")})
	r2.m.Recover(context.Background())
	if len(r2.served) != 0 || r2.m.Status().Open || r2.revoke != 1 || len(r2.run.Ran("delete rule inet dmz input handle 42")) != 1 {
		t.Errorf("served %v revoke %d log %v", r2.served, r2.revoke, r2.run.Log)
	}
	if _, err := os.Stat(r.m.Path); !os.IsNotExist(err) {
		t.Error("state left")
	}
	if len(*logs) != 1 || !strings.Contains((*logs)[0], "eth0") {
		t.Errorf("logs %v", *logs)
	}
}

// R-CLI-58: an address the admin owned (dmzd did not add it) that has vanished is not invented again: cleanup.
func TestRecover_RCLI58_ForeignAddressGoneCleansUp(t *testing.T) {
	r := newRig(t)
	r.run.On(`^ip -j addr show dev eth0`, ipJ("203.0.113.5"))
	_, _, _ = r.m.Start(context.Background(), req)
	r2, _ := restarted(t, r, time.Minute) // newRig's answer has no 203.0.113.5
	r2.m.Recover(context.Background())
	if len(r2.served) != 0 || r2.revoke != 1 || len(r2.run.Ran("ip addr add")) != 0 {
		t.Errorf("served %v revoke %d log %v", r2.served, r2.revoke, r2.run.Log)
	}
}

// R-CLI-58: the listener cannot bind again (the port is taken): cleanup, not a half-open state.
func TestRecover_RCLI58_BindFailureCleansUp(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2, logs := restarted(t, r, time.Minute)
	r2.failServe = errors.New("address in use")
	r2.m.Recover(context.Background())
	if r2.revoke != 1 || r2.m.Status().Open || len(*logs) != 1 || !strings.Contains((*logs)[0], "address in use") {
		t.Errorf("revoke %d logs %v", r2.revoke, *logs)
	}
}

// R-CLI-58, R-SEC-45: the state is there but the token file is not: the listener would admit nobody, so it is removed.
func TestRecover_RSEC45_NoTokenNoListener(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2, _ := restarted(t, r, time.Minute)
	r2.m.HaveToken = func() bool { return false }
	r2.m.Recover(context.Background())
	if len(r2.served) != 0 || r2.m.Status().Open {
		t.Errorf("served %v", r2.served)
	}
}

// R-CLI-58, R-SEC-45: with no state file, Recover only clears a stray token file.
func TestRecover_RCLI58_NoStateRevokesStrayToken(t *testing.T) {
	r := newRig(t)
	r.m.Recover(context.Background())
	if r.revoke != 1 || len(r.served) != 0 {
		t.Errorf("revoke %d served %v", r.revoke, r.served)
	}
}

// R-CLI-58: an apply replaces table inet dmz and drops the temporary rule; the daemon's tick puts it back.
func TestTick_RCLI58_ReinsertsTheRuleAfterAnApply(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r.run.On(`^nft -a list chain inet dmz input`, apply.Result{Stdout: "chain input {\n}\n"})
	r.run.On(`^nft --echo --handle insert rule`, apply.Result{Stdout: "# handle 77\n"})
	r.m.Tick(context.Background())
	if len(r.run.Ran("insert rule")) != 2 {
		t.Fatalf("not re-inserted: %v", r.run.Log)
	}
	r.run.On(`^nft -a list chain inet dmz input`, apply.Result{Stdout: "x accept comment \"dmzd-emergency\" # handle 77\n"})
	_ = r.m.Stop(context.Background())
	if len(r.run.Ran("delete rule inet dmz input handle 77")) != 1 {
		t.Errorf("new handle not used: %v", r.run.Log)
	}
}

func ipJ(addrs ...string) apply.Result {
	var ai []map[string]any
	for _, a := range addrs {
		fam := "inet"
		if strings.Contains(a, ":") {
			fam = "inet6"
		}
		ai = append(ai, map[string]any{"family": fam, "local": a, "prefixlen": 24})
	}
	b, _ := json.Marshal([]any{map[string]any{"ifname": "eth0", "addr_info": ai}})
	return apply.Result{Stdout: string(b)}
}

// Q-CLI-17, R-CLI-58: Resolve fills the defaults from the interface and refuses before anything is changed.
func TestResolve_RCLI58_Q_CLI17(t *testing.T) {
	wan := []netip.Addr{netip.MustParseAddr("203.0.113.2")}
	cases := []struct {
		name     string
		addrs    []string
		wan      []netip.Addr
		req      Request
		wantAddr string
		wantFrom Nets
		wantAdd  bool // the address is not on the interface and would be added
		wantErr  string
	}{
		{"interface is mandatory", []string{"10.0.0.1"}, nil, Request{}, "", nil, false, "--iface is required"},
		{"no address on the interface", nil, nil, Request{Iface: "eth0"}, "", nil, false, "has no address"},
		{"no address, explicit address is no way out", nil, nil, Request{Iface: "eth0", Address: "10.9.9.9"}, "", nil, false, "has no address"},
		{"one private address, no flags", []string{"10.0.0.1"}, nil, Request{Iface: "eth0"}, "10.0.0.1", RFC1918, false, ""},
		{"private plus link-local v6 is still one", []string{"192.168.1.1", "fe80::1"}, nil, Request{Iface: "eth0"}, "192.168.1.1", RFC1918, false, ""},
		{"several private addresses", []string{"10.0.0.1", "192.168.1.1"}, nil, Request{Iface: "eth0"}, "", nil, false, "10.0.0.1, 192.168.1.1"},
		{"several private, one named", []string{"10.0.0.1", "192.168.1.1"}, nil, Request{Iface: "eth0", Address: "192.168.1.1"}, "192.168.1.1", RFC1918, false, ""},
		{"only a public address, no --address", []string{"203.0.113.9"}, nil, Request{Iface: "eth0"}, "", nil, false, "--address"},
		{"public explicit address without --from", []string{"203.0.113.9"}, nil, Request{Iface: "eth0", Address: "203.0.113.9"}, "", nil, false, "--from is required"},
		{"public explicit address with --from", []string{"203.0.113.9"}, nil, Request{Iface: "eth0", Address: "203.0.113.9", From: Nets{"198.51.100.0/24"}}, "203.0.113.9", Nets{"198.51.100.0/24"}, false, ""},
		{"public with match-all is still refused", []string{"203.0.113.9"}, nil, Request{Iface: "eth0", Address: "203.0.113.9", From: Nets{"0.0.0.0/0"}}, "", nil, false, "every address"},
		{"WAN-side interface needs --from", []string{"203.0.113.2", "10.0.0.1"}, wan, Request{Iface: "eth0"}, "", nil, false, "WAN-side"},
		{"WAN-side interface, private address, --from given", []string{"203.0.113.2", "10.0.0.1"}, wan, Request{Iface: "eth0", From: Nets{"10.1.0.0/16"}}, "10.0.0.1", Nets{"10.1.0.0/16"}, false, ""},
		{"repeated --from", []string{"10.0.0.1"}, nil, Request{Iface: "eth0", From: Nets{"10.1.0.0/16", "192.168.5.7/24", "10.1.0.0/16"}}, "10.0.0.1", Nets{"10.1.0.0/16", "192.168.5.0/24"}, false, ""},
		{"an address the interface lacks, on an addressed interface", []string{"10.0.0.1"}, nil, Request{Iface: "eth0", Address: "10.0.0.77"}, "10.0.0.77", RFC1918, true, ""},
		{"a public address the interface lacks needs --from", []string{"10.0.0.1"}, nil, Request{Iface: "eth0", Address: "203.0.113.77"}, "", nil, false, "--from is required"},
		{"IPv6 address is not defaulted", []string{"2001:db8::5"}, nil, Request{Iface: "eth0"}, "", nil, false, "no IPv4"},
		{"IPv6 explicit needs --from", []string{"2001:db8::5"}, nil, Request{Iface: "eth0", Address: "2001:db8::5"}, "", nil, false, "--from is required"},
		{"wildcard", []string{"10.0.0.1"}, nil, Request{Iface: "eth0", Address: "0.0.0.0"}, "", nil, false, "wildcard"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			run := &apply.FakeRunner{}
			run.On(`^ip -j addr show dev eth0`, ipJ(c.addrs...))
			got, pl, err := Resolve(context.Background(), run, c.wan, c.req)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("err = %v, want %q", err, c.wantErr)
				}
			} else if err != nil {
				t.Fatalf("refused: %v", err)
			} else {
				if got.Address != c.wantAddr || strings.Join(got.From, ",") != strings.Join(c.wantFrom, ",") {
					t.Errorf("got %s from %v, want %s from %v", got.Address, got.From, c.wantAddr, c.wantFrom)
				}
				if pl.AddressOnIface == c.wantAdd {
					t.Errorf("AddressOnIface = %v, want %v", pl.AddressOnIface, !c.wantAdd)
				}
			}
			for _, l := range run.Log { // Resolve changes nothing
				if !strings.HasPrefix(l, "ip -j addr show") {
					t.Errorf("Resolve ran %q", l)
				}
			}
		})
	}
}

// Q-CLI-17: with no --from the temporary rule admits all of RFC1918 through one anonymous set; the state and the status list the networks.
func TestStart_RCLI58_Q_CLI17_DefaultFromIsAllRFC1918(t *testing.T) {
	r := newRig(t)
	r.run.On(`^ip -j addr show dev eth0`, ipJ("10.0.0.1"))
	st, _, err := r.m.Start(context.Background(), Request{Iface: "eth0"})
	if err != nil {
		t.Fatal(err)
	}
	if st.Address != "10.0.0.1" || strings.Join(st.From, ",") != "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16" {
		t.Errorf("status %+v", st)
	}
	rule := r.run.Ran("nft --echo --handle insert rule")
	if len(rule) != 1 || !strings.Contains(rule[0], "iifname eth0 ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 8443 accept") {
		t.Errorf("rule: %v", rule)
	}
	if len(r.run.Ran("ip addr add")) != 0 {
		t.Errorf("added an address: %v", r.run.Log)
	}
	if got := ReadStatus(r.m.Path, r.clk.Now()); strings.Join(got.From, ",") != strings.Join(st.From, ",") {
		t.Errorf("state file lists %v", got.From)
	}
}

// Q-CLI-17: the daemon validates again: a WAN-side interface with no --from is refused (a Refusal), nothing is changed.
func TestStart_RCLI58_Q_CLI17_DaemonRefusesWanSideWithoutFrom(t *testing.T) {
	r := newRig(t)
	r.run.On(`^ip -j addr show dev eth0`, ipJ("203.0.113.2", "10.0.0.1"))
	r.m.Wan = func() []netip.Addr { return []netip.Addr{netip.MustParseAddr("203.0.113.2")} }
	_, _, err := r.m.Start(context.Background(), Request{Iface: "eth0", Address: "10.0.0.1"})
	var ref *Refusal
	if !errors.As(err, &ref) || !strings.Contains(err.Error(), "WAN-side") {
		t.Fatalf("err = %v", err)
	}
	if len(r.run.Ran("nft")) != 0 || len(r.run.Ran("ip addr")) != 0 || r.minted != 0 {
		t.Errorf("something was changed: %v", r.run.Log)
	}
}

// Q-CLI-17: an old state file (and an old client) carries from as one string.
func TestNets_RCLI58_Q_CLI17_AcceptsOneString(t *testing.T) {
	var q Request
	if err := json.Unmarshal([]byte(`{"iface":"eth0","from":"198.51.100.0/24"}`), &q); err != nil || len(q.From) != 1 {
		t.Fatalf("%v %+v", err, q)
	}
	if err := json.Unmarshal([]byte(`{"from":["a","b"]}`), &q); err != nil || len(q.From) != 2 {
		t.Fatalf("%v %+v", err, q)
	}
}
