// SPDX-License-Identifier: GPL-2.0-only

package emergency

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
)

func TestValidate_RCLI58_Refusals(t *testing.T) {
	ok := Request{Iface: "eth0", Address: "203.0.113.5", From: "198.51.100.0/24"}
	cases := []struct {
		name string
		mod  func(*Request)
		want string // "" = accepted
	}{
		{"good", func(*Request) {}, ""},
		{"good v6", func(r *Request) { r.Address, r.From = "2001:db8::5", "2001:db8:1::/48" }, ""},
		{"wildcard v4", func(r *Request) { r.Address = "0.0.0.0" }, "wildcard"},
		{"wildcard v6", func(r *Request) { r.Address = "::" }, "wildcard"},
		{"a name", func(r *Request) { r.Address = "fw.example.com" }, "not a name"},
		{"missing from", func(r *Request) { r.From = "" }, "--from is required"},
		{"match-all v4", func(r *Request) { r.From = "0.0.0.0/0" }, "every address"},
		{"match-all v6", func(r *Request) { r.Address, r.From = "2001:db8::5", "::/0" }, "every address"},
		{"from is a name", func(r *Request) { r.From = "office" }, "CIDR"},
		{"family mismatch", func(r *Request) { r.From = "2001:db8::/32" }, "same family"},
		{"bad iface", func(r *Request) { r.Iface = "eth0; rm" }, "interface name"},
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

var req = Request{Iface: "eth0", Address: "203.0.113.5", From: "198.51.100.0/24", Seconds: 600}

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
	r.run.On(`^ip -o addr show dev eth0`, apply.Result{Stdout: "2: eth0    inet 203.0.113.5/29 scope global eth0\n"})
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

// R-CLI-58: after a restart of dmzd the state is read; a listener left behind is removed (the choice: removed, never re-established).
func TestRecover_RCLI58_RemovesAnOrphan(t *testing.T) {
	r := newRig(t)
	_, _, _ = r.m.Start(context.Background(), req)
	r2 := newRig(t) // a new daemon, same state file
	r2.m.Path = r.m.Path
	r2.m.Recover(context.Background())
	if len(r2.run.Ran("delete rule inet dmz input handle 42")) != 1 || len(r2.run.Ran("ip addr del 203.0.113.5/32 dev eth0")) != 1 || r2.revoke != 1 {
		t.Errorf("log %v revoke %d", r2.run.Log, r2.revoke)
	}
	if _, err := os.Stat(r.m.Path); !os.IsNotExist(err) {
		t.Error("state left")
	}
	r2.m.Recover(context.Background()) // nothing to do twice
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
