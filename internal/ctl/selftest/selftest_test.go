// SPDX-License-Identifier: GPL-2.0-only

package selftest

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"git.ashbyte.com/Firewallers/dmzd/internal/testutil"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/doctor"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// fakeConn is a socket that answers a read with a canned reply.
type fakeConn struct {
	reply func(req []byte) []byte
	got   []byte
	once  bool // the reply is given once, then EOF (the Kea client reads until the bytes parse)
	spent bool
}

func (f *fakeConn) Write(b []byte) (int, error) {
	f.got = append([]byte(nil), b...)
	return len(b), nil
}
func (f *fakeConn) Read(b []byte) (int, error) {
	if f.reply == nil || f.spent {
		return 0, errors.New("i/o timeout")
	}
	f.spent = f.once
	return copy(b, f.reply(f.got)), nil
}
func (f *fakeConn) Close() error                       { return nil }
func (f *fakeConn) LocalAddr() net.Addr                { return nil }
func (f *fakeConn) RemoteAddr() net.Addr               { return nil }
func (f *fakeConn) SetDeadline(t time.Time) error      { return nil }
func (f *fakeConn) SetReadDeadline(t time.Time) error  { return nil }
func (f *fakeConn) SetWriteDeadline(t time.Time) error { return nil }

// dnsReply answers a query with response code rc.
func dnsReply(rc byte) func([]byte) []byte {
	return func(q []byte) []byte {
		a := append([]byte(nil), q[:12]...)
		a[2] |= 0x80
		a[3] = rc
		binary.BigEndian.PutUint16(a[4:], 0)
		return a
	}
}

type box struct {
	t     *testing.T
	root  string
	cfg   string
	run   *apply.FakeRunner
	env   *Env
	dials []string
	dns   func([]byte) []byte
	tcpOK bool
	kea   string
}

const nftJSON = `{"nftables":[{"metainfo":{}},{"table":{"name":"dmz"}},
 {"chain":{"name":"input"}},{"chain":{"name":"forward"}},{"chain":{"name":"output"}},{"chain":{"name":"drop_log"}},{"chain":{"name":"postrouting"}},{"chain":{"name":"antispoof"}},{"chain":{"name":"prerouting"}},{"chain":{"name":"nat_guard"}},
 {"rule":{"chain":"input","expr":[{"accept":null}]}},{"rule":{"chain":"postrouting","expr":[{"masquerade":null}]}}]}`

// newBox is a healthy node: the rendered nftables file on disk, every tool answering as it should.
func newBox(t *testing.T, cfgPath string) *box {
	t.Helper()
	b, err := testutil.ReadExample(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	cfg := filepath.Join(root, "gateway.yml")
	write(t, cfg, string(b))
	m, err := status.LoadModel(cfg)
	if err != nil {
		t.Fatal(err)
	}
	hooverlay.Attach(m, func(p string) string { return paths.RP(root, p) })
	for _, f := range render.Render(m).Files {
		if f.Path == paths.NftFile {
			write(t, filepath.Join(root, f.Path), f.Content)
		}
	}
	write(t, filepath.Join(root, "proc/sys/net/ipv4/ip_forward"), "1\n")
	x := &box{t: t, root: root, cfg: cfg, run: &apply.FakeRunner{}, dns: dnsReply(0), tcpOK: true, kea: `[{"result":0,"arguments":{"pid":1}}]`}
	n := len(status.ConfiguredUnits(m))
	x.run.On(`^nft -j list table inet dmz$`, apply.Result{Stdout: nftJSON})
	x.run.On(`^systemctl is-active`, apply.Result{Stdout: strings.Repeat("active\n", n)})
	x.run.On(`^ip -j route show default$`, apply.Result{Stdout: `[{"dst":"default","gateway":"203.0.113.1","dev":"wan0"}]`})
	x.run.On(`^ping -c 1 -W 2 `, apply.Result{})
	x.run.On(`^ss `, apply.Result{Stdout: "UNCONN 0 0 0.0.0.0:67 0.0.0.0:*\nUNCONN 0 0 10.10.0.1:53 0.0.0.0:*\n"})
	x.run.On(`^chronyc tracking$`, apply.Result{Stdout: "Reference ID : 1\nSystem time     : 0.000012345 seconds fast of NTP time\nLeap status     : Normal\n"})
	x.env = &Env{Root: root, ConfigPath: cfg,
		Run: func(argv ...string) cli.Result {
			c := &cli.Ctx{Runner: x.run, Ctx: context.Background()}
			return c.ExecRaw(time.Second, apply.Cmd{Argv: argv})
		},
		Dial: func(network, addr string, _ time.Duration) (net.Conn, error) {
			x.dials = append(x.dials, network+" "+addr)
			if network == "tcp" && !x.tcpOK {
				return nil, errors.New("connection refused")
			}
			return &fakeConn{reply: x.dns}, nil
		},
		KeaDial: func(string, time.Duration) (net.Conn, error) {
			return &fakeConn{once: true, reply: func([]byte) []byte { return []byte(x.kea) }}, nil
		},
		Daemon: func() (string, error) { return "1.2.3", nil },
		Doctor: func() []doctor.Finding { return []doctor.Finding{{Check: "config", Level: doctor.OK}} },
	}
	return x
}

func write(t *testing.T, p, s string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o644); err != nil {
		t.Fatal(err)
	}
}

func standalone() string {
	return filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml")
}

func one(t *testing.T, x *box, id string) Result {
	t.Helper()
	rs, err := Execute(x.env, []string{id})
	if err != nil || len(rs) != 1 {
		t.Fatalf("%s: %v %v", id, rs, err)
	}
	return rs[0]
}

func TestHealthy_RCLI44_AllPass(t *testing.T) {
	x := newBox(t, standalone())
	rs, err := Execute(x.env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(rs) != len(table) {
		t.Fatalf("%d results for %d checks", len(rs), len(table))
	}
	for _, r := range rs {
		want := Pass
		switch r.ID {
		case "ha.state", "api.lan", "bgp.admitted":
			want = Skip
		}
		if r.Outcome != want {
			t.Errorf("%s: %s %q, want %s", r.ID, r.Outcome, r.Text, want)
		}
	}
	if ExitCode(rs) != 0 {
		t.Errorf("exit %d", ExitCode(rs))
	}
}

func TestChecks_RCLI45_RCLI46_Outcomes(t *testing.T) {
	tests := []struct {
		name   string
		id     string
		mutate func(x *box)
		want   Outcome
		in     string
	}{
		{"rules differ", "rules.rendered", func(x *box) { write(t, filepath.Join(x.root, paths.NftFile), "table inet dmz {}\n") }, Fail, "differs"},
		{"rules never applied", "rules.rendered", func(x *box) { os.Remove(filepath.Join(x.root, paths.NftFile)) }, Fail, "never applied"},
		{"table not loaded", "rules.loaded", func(x *box) { x.run.On(`^nft -j`, apply.Result{Code: 1, Stderr: "Error: No such file or directory"}) }, Fail, "not loaded"},
		{"chain missing", "rules.loaded", func(x *box) {
			x.run.On(`^nft -j`, apply.Result{Stdout: `{"nftables":[{"chain":{"name":"input"}},{"rule":{"chain":"input","expr":[]}}]}`})
		}, Fail, "forward"},
		{"no rules", "rules.loaded", func(x *box) {
			x.run.On(`^nft -j`, apply.Result{Stdout: `{"nftables":[{"chain":{"name":"input"}},{"chain":{"name":"forward"}},{"chain":{"name":"output"}},{"chain":{"name":"drop_log"}},{"chain":{"name":"postrouting"}},{"chain":{"name":"antispoof"}},{"chain":{"name":"prerouting"}},{"chain":{"name":"nat_guard"}}]}`})
		}, Fail, "no rules"},
		{"no nat rule", "nat.loaded", func(x *box) {
			x.run.On(`^nft -j`, apply.Result{Stdout: `{"nftables":[{"rule":{"chain":"input","expr":[{"accept":null}]}}]}`})
		}, Fail, "none"},
		{"service down", "services", func(x *box) {
			x.run.On(`^systemctl is-active`, apply.Result{Stdout: "active\ninactive\nactive\nactive\n", Code: 3})
		}, Fail, "inactive"},
		{"systemctl missing", "services", func(x *box) { x.run.On(`^systemctl`, apply.Result{Err: errors.New("not found")}) }, Skip, "command not found"},
		{"forwarding off", "forward.sysctl", func(x *box) { write(t, filepath.Join(x.root, "proc/sys/net/ipv4/ip_forward"), "0\n") }, Fail, "does not forward"},
		{"no default route", "route.default", func(x *box) { x.run.On(`^ip -j route`, apply.Result{Stdout: "[]"}) }, Fail, "no IPv4 default"},
		{"wrong gateway", "route.default", func(x *box) {
			x.run.On(`^ip -j route`, apply.Result{Stdout: `[{"dst":"default","gateway":"198.51.100.1","dev":"wan0"}]`})
		}, Fail, "198.51.100.1"},
		{"gateway silent", "wan.gateway", func(x *box) {
			x.run.On(`^ping `, apply.Result{Code: 1})
			x.run.On(`^ip -j neigh`, apply.Result{Stdout: `[{"dst":"203.0.113.1","state":["FAILED"]}]`})
		}, Fail, "does not answer"},
		{"gateway drops icmp", "wan.gateway", func(x *box) {
			x.run.On(`^ping `, apply.Result{Code: 1})
			x.run.On(`^ip -j neigh`, apply.Result{Stdout: `[{"dst":"203.0.113.1","lladdr":"aa:bb:cc:00:00:99","state":["REACHABLE"]}]`})
		}, Pass, "ARP"},
		{"dns refused", "dns.answer", func(x *box) { x.dns = dnsReply(5) }, Fail, "response code 5"},
		{"dns silent", "dns.answer", func(x *box) { x.dns = nil }, Fail, "no answer"},
		{"dns nxdomain is an answer", "dns.answer", func(x *box) { x.dns = dnsReply(3) }, Pass, "10.10.0.1"},
		{"kea down", "dhcp.kea", func(x *box) { x.kea = `[{"result":1,"text":"boom"}]` }, Fail, "boom"},
		{"no dhcp socket", "dhcp.socket", func(x *box) { x.run.On(`^ss `, apply.Result{Stdout: "UNCONN 0 0 10.10.0.1:53 0.0.0.0:*\n"}) }, Fail, "udp 67"},
		{"daemon silent", "daemon.api", func(x *box) { x.env.Daemon = func() (string, error) { return "", errors.New("connection refused") } }, Fail, "refused"},
		{"daemon no socket", "daemon.api", func(x *box) { x.env.Daemon = nil }, Skip, "no management socket"},
		{"clock unsynchronised", "time.sync", func(x *box) {
			x.run.On(`^chronyc`, apply.Result{Stdout: "System time : 0.000001 seconds slow of NTP time\nLeap status : Not synchronised\n"})
		}, Fail, "not synchronised"},
		{"clock far off", "time.sync", func(x *box) {
			x.run.On(`^chronyc`, apply.Result{Stdout: "System time : 42.5 seconds fast of NTP time\nLeap status : Normal\n"})
		}, Fail, "42.500"},
		{"chronyc missing", "time.sync", func(x *box) { x.run.On(`^chronyc`, apply.Result{Err: errors.New("not found")}) }, Skip, "not installed"},
		{"doctor defect", "doctor", func(x *box) {
			x.env.Doctor = func() []doctor.Finding {
				return []doctor.Finding{{Check: "ha.vrrp", Level: doctor.Defect}, {Check: "sysctl", Level: doctor.Warn}}
			}
		}, Fail, "ha.vrrp"},
		{"doctor warnings pass", "doctor", func(x *box) {
			x.env.Doctor = func() []doctor.Finding { return []doctor.Finding{{Check: "sysctl", Level: doctor.Warn}} }
		}, Pass, "1 warning"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x := newBox(t, standalone())
			tc.mutate(x)
			r := one(t, x, tc.id)
			if r.Outcome != tc.want || !strings.Contains(r.Text, tc.in) {
				t.Errorf("%s: %s %q, want %s containing %q", tc.id, r.Outcome, r.Text, tc.want, tc.in)
			}
			if (tc.want == Fail) != (ExitCode([]Result{r}) == 1) {
				t.Errorf("exit code does not follow the outcome")
			}
		})
	}
}

func TestAPILan_RCLI46(t *testing.T) {
	x := newBox(t, standalone())
	if r := one(t, x, "api.lan"); r.Outcome != Skip {
		t.Fatalf("api not allowed from the LAN: %+v", r)
	}
	b, _ := os.ReadFile(x.cfg)
	write(t, x.cfg, strings.Replace(string(b), "[ssh, dhcp, dns, icmp]", "[ssh, dhcp, dns, icmp, api]", 1))
	if r := one(t, x, "api.lan"); r.Outcome != Pass || !strings.Contains(r.Text, "10.10.0.1:8443") {
		t.Errorf("listening: %+v", r)
	}
	x.tcpOK = false
	if r := one(t, x, "api.lan"); r.Outcome != Fail || !strings.Contains(r.Text, "set api.listen: 10.10.0.1:8443") {
		t.Errorf("refused: %+v", r)
	}
}

// TestAPILan_RAPI14_FollowsApiListen: with api.listen the check dials that address and port, whatever lan_to_local says.
func TestAPILan_RAPI14_FollowsApiListen(t *testing.T) {
	x := newBox(t, standalone())
	b, _ := os.ReadFile(x.cfg)
	write(t, x.cfg, "schema_version: 2\n"+string(b)+"api: {listen: '10.10.0.1:9443'}\n")
	if r := one(t, x, "api.lan"); r.Outcome != Pass || !strings.Contains(r.Text, "10.10.0.1:9443 accepts a connection (api.listen)") {
		t.Errorf("listening: %+v", r)
	}
	x.tcpOK = false
	if r := one(t, x, "api.lan"); r.Outcome != Fail || !strings.Contains(r.Text, "10.10.0.1:9443 (api.listen)") {
		t.Errorf("refused: %+v", r)
	}
}

func TestHA_RCLI46_RoleAndVIP(t *testing.T) {
	cfg := filepath.Join("..", "..", "..", "examples", "vip-ha", "node-a.yml")
	m, err := status.LoadModel(newBox(t, cfg).cfg)
	if err != nil {
		t.Fatal(err)
	}
	vip := m.Ha.VipLan.Addr.String()
	here := fmt.Sprintf(`[{"ifname":"lan0","addr_info":[{"local":"%s"}]}]`, vip)
	away := `[{"ifname":"lan0","addr_info":[{"local":"10.0.0.99"}]}]`
	tests := []struct {
		name, state, ip string
		want            Outcome
		in              string
	}{
		{"master with the vip", "MASTER", here, Pass, "role MASTER"},
		{"master without the vip", "MASTER", away, Fail, "on no interface"},
		{"backup without the vip", "BACKUP", away, Pass, "not here"},
		{"backup holding the vip", "BACKUP", here, Fail, "role BACKUP but"},
		{"fault", "FAULT", away, Fail, "FAULT"},
		{"no state file", "", away, Fail, "no VRRP state"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			x := newBox(t, cfg)
			if tc.state != "" {
				write(t, filepath.Join(x.root, paths.HAStateFile), tc.state+"\n")
			}
			x.run.On(`^ip -j addr$`, apply.Result{Stdout: tc.ip})
			r := one(t, x, "ha.state")
			if r.Outcome != tc.want || !strings.Contains(r.Text, tc.in) {
				t.Errorf("%s %q, want %s containing %q", r.Outcome, r.Text, tc.want, tc.in)
			}
		})
	}
	x := newBox(t, standalone())
	if r := one(t, x, "ha.state"); r.Outcome != Skip {
		t.Errorf("standalone: %+v", r)
	}
}

func TestSharedStandbySkipsGateway_RCLI46(t *testing.T) {
	x := newBox(t, filepath.Join("..", "..", "..", "reference", "examples", "gateway-ha-shared-wan.yml"))
	write(t, filepath.Join(x.root, paths.HAStateFile), "BACKUP\n")
	if r := one(t, x, "wan.gateway"); r.Outcome != Skip {
		t.Errorf("standby: %+v", r)
	}
}

func TestBrokenConfig_RCLI44(t *testing.T) {
	x := newBox(t, standalone())
	write(t, x.cfg, "wan: [not a map\n")
	rs, err := Execute(x.env, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range rs {
		switch r.ID {
		case "config":
			if r.Outcome != Fail {
				t.Errorf("config: %+v", r)
			}
		default:
			if r.Outcome != Skip {
				t.Errorf("%s: %+v", r.ID, r)
			}
		}
	}
	if ExitCode(rs) != 1 {
		t.Errorf("exit %d", ExitCode(rs))
	}
}

func TestSelectAndUnknown_RCLI44(t *testing.T) {
	x := newBox(t, standalone())
	rs, err := Execute(x.env, []string{"time.sync", "config"})
	if err != nil || len(rs) != 2 || rs[0].ID != "config" || rs[1].ID != "time.sync" {
		t.Fatalf("%v %v", rs, err)
	}
	if _, err := Execute(x.env, []string{"nope"}); err == nil || !strings.Contains(err.Error(), "unknown check") {
		t.Errorf("unknown id: %v", err)
	}
	for _, l := range x.run.Log { // only the selected checks ran
		if !strings.HasPrefix(l, "chronyc") {
			t.Errorf("unselected tool ran: %s", l)
		}
	}
}

// R-CLI-44: the command never changes state; the commands it runs are read-only, and the sockets it opens are the box's own addresses.
func TestReadOnlyAndLocalOnly_RCLI44(t *testing.T) {
	x := newBox(t, standalone())
	if _, err := Execute(x.env, nil); err != nil {
		t.Fatal(err)
	}
	for _, l := range x.run.Log {
		w := strings.Fields(l)
		switch {
		case w[0] == "nft" && strings.Join(w[1:], " ") == "-j list table inet dmz":
		case w[0] == "systemctl" && w[1] == "is-active":
		case w[0] == "ip" && w[1] == "-j" && (w[2] == "route" || w[2] == "addr" || w[2] == "neigh") && !contains(w, "add") && !contains(w, "del"):
		case w[0] == "ping" && w[len(w)-1] == "203.0.113.1": // the configured gateway: the box's own next hop
		case w[0] == "ss" || w[0] == "chronyc":
		case l == "conntrack -L -o extended": // R-NAT-10: read only
		default:
			t.Errorf("unexpected command: %s", l)
		}
	}
	for _, d := range x.dials {
		if !strings.Contains(d, " 10.10.0.1:") {
			t.Errorf("a socket beyond the box: %s", d)
		}
	}
}

func TestPrint_RCLI44(t *testing.T) {
	rs := []Result{{"config", Pass, "valid"}, {"services", Fail, "not active: x"}, {"ha.state", Skip, "HA is not enabled"}}
	var out, errb bytes.Buffer
	c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb}
	if code := Print(c, rs, false); code != 1 {
		t.Errorf("exit %d", code)
	}
	for _, s := range []string{"  pass  config", "  FAIL  services", "  skip  ha.state", "1 passed, 1 failed, 1 skipped"} {
		if !strings.Contains(out.String(), s) {
			t.Errorf("human output lacks %q:\n%s", s, out.String())
		}
	}
	out.Reset()
	Print(c, rs, true)
	var j struct {
		Exit    int
		Results []Result
	}
	if err := json.Unmarshal(out.Bytes(), &j); err != nil || j.Exit != 1 || len(j.Results) != 3 || j.Results[1].Outcome != Fail || j.Results[1].ID != "services" {
		t.Errorf("json: %v %+v\n%s", err, j, out.String())
	}
}

func TestCommand_RCLI44_ExitCodes(t *testing.T) {
	x := newBox(t, standalone())
	run := func(args ...string) (int, string, string) {
		var out, errb bytes.Buffer
		vars := map[string]string{"DMZ_ROOT": x.root, "DMZ_CONFIG": x.cfg}
		c := &cli.Ctx{Prog: "dmzctl", Stdout: &out, Stderr: &errb, Stdin: strings.NewReader(""), Env: func(k string) string { return vars[k] },
			Runner: x.run, Now: time.Now, Ctx: context.Background()}
		rc := cli.Execute(c, &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "test", Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool}},
			Args: []*cli.Arg{{Name: "check", N: cli.Star}}, Run: Run}}}, append([]string{"test"}, args...))
		return rc, out.String(), errb.String()
	}
	if rc, out, _ := run("config", "--json"); rc != 0 || !strings.Contains(out, `"id": "config"`) {
		t.Errorf("config: %d %s", rc, out)
	}
	if rc, _, errs := run("bogus"); rc != 2 || !strings.Contains(errs, "unknown check") {
		t.Errorf("unknown: %d %s", rc, errs)
	}
	if rc, out, _ := run("forward.sysctl"); rc != 0 || !strings.Contains(out, "pass  forward.sysctl") {
		t.Errorf("forward: %d %s", rc, out)
	}
}

func TestIDsUnique_RCLI44(t *testing.T) {
	seen := map[string]bool{}
	for _, id := range IDs() {
		if seen[id] {
			t.Errorf("duplicate id %s", id)
		}
		seen[id] = true
	}
}

// R-CLI-47: the daemon's hook runs the same function as dmzctl test, with the daemon's own version, and refuses an unknown id.
func TestDaemonHook_RCLI47(t *testing.T) {
	if api.SelfTestReport == nil {
		t.Fatal("the selftest package must set api.SelfTestReport")
	}
	if _, err := api.SelfTestReport("", filepath.Join(t.TempDir(), "none.yml"), []string{"nope"}); err == nil || !strings.Contains(err.Error(), "unknown check") {
		t.Errorf("unknown id: %v", err)
	}
	out, err := api.SelfTestReport("", filepath.Join(t.TempDir(), "none.yml"), []string{"config"})
	if err != nil {
		t.Fatal(err)
	}
	m := out.(map[string]any)
	rs := m["results"].([]Result)
	if len(rs) != 1 || rs[0].ID != "config" || rs[0].Outcome != Fail || m["exit"] != 1 {
		t.Errorf("a missing config fails the config check: %v", m)
	}
}

// Q-RTG-2: `dmzctl test bgp.admitted` passes when the loaded input chain holds the rule of every neighbor, fails naming the neighbor that has none, skips without routing.bgp.
func TestBGPAdmitted_RRTG5(t *testing.T) {
	base, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", "gateway-standalone.yml"))
	if err != nil {
		t.Fatal(err)
	}
	doc := string(base) + "\nschema_version: 2\nrouting:\n  router_id: 10.10.0.1\n  bgp:\n    enabled: true\n    asn: 64512\n    neighbors:\n      - {name: core0, address: 10.10.0.2, asn: 64513}\n"
	cfg := filepath.Join(t.TempDir(), "gateway.yml")
	write(t, cfg, doc)
	x := newBox(t, cfg)
	x.run.On(`^nft list chain inet dmz input$`, apply.Result{Stdout: `chain input { iifname "lan0" ip saddr 10.10.0.2 tcp dport 179 accept comment "bgp core0" }`})
	if r := one(t, x, "bgp.admitted"); r.Outcome != Pass || !strings.Contains(r.Text, "1 BGP neighbor(s)") {
		t.Errorf("rule loaded: %+v", r)
	}
	x.run.On(`^nft list chain inet dmz input$`, apply.Result{Stdout: `chain input { iifname "lan0" tcp dport 22 accept }`})
	if r := one(t, x, "bgp.admitted"); r.Outcome != Fail || !strings.Contains(r.Text, "core0 (10.10.0.2)") {
		t.Errorf("rule missing: %+v", r)
	}
	plain := newBox(t, standalone())
	if r := one(t, plain, "bgp.admitted"); r.Outcome != Skip {
		t.Errorf("no BGP: %+v", r)
	}
}
