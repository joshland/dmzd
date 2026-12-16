// SPDX-License-Identifier: GPL-2.0-only

// Package selftest is `dmzctl test` (F-5, R-CLI-44): checks that the running box does what its configuration says, run from the box itself. Every check has an id
// and can be run alone. It never changes state and never sends traffic to a third party: the probes go to the box's own addresses and sockets, and one ICMP
// echo to its own next hop (the WAN gateway, R-CLI-46).
package selftest

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/doctor"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/status"
	"git.ashbyte.com/Firewallers/dmzd/internal/distro"
	hooverlay "git.ashbyte.com/Firewallers/dmzd/internal/ha/overlay"
	"git.ashbyte.com/Firewallers/dmzd/internal/kea"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/natleak"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

func init() {
	// R-CLI-47: the daemon runs the same checks for GET /v1/test.
	api.SelfTestReport = func(root, configPath string, ids []string) (any, error) {
		rs, err := Execute(NewDaemonEnv(root, configPath), ids)
		if err != nil {
			return nil, err
		}
		return map[string]any{"version": version.Version, "exit": ExitCode(rs), "results": rs}, nil
	}
	cli.Register(&cli.Spec{
		Name: "test", Root: cli.RootYes,
		Help: "check that the running box does what the config says (read-only, no third-party traffic)",
		Desc: "Runs the self-test checks (R-CLI-44 to R-CLI-46), or only those named. Exit 0: no check failed (a check that does not apply is skipped). " +
			"Exit 1: at least one check failed. Exit 2: an unknown check id.",
		Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print the results as JSON"}},
		Args:  []*cli.Arg{{Name: "check", N: cli.Star, Help: "check ids to run (default: all)"}},
		Run:   Run,
	})
}

// Outcome of one check.
type Outcome string

const (
	Pass Outcome = "pass"
	Fail Outcome = "fail"
	Skip Outcome = "skip"
)

// Result is one check's outcome.
type Result struct {
	ID      string  `json:"id"`
	Outcome Outcome `json:"result"`
	Text    string  `json:"text"`
}

// Env is what the checks use; tests replace every part of it.
type Env struct {
	Root       string
	ConfigPath string
	Run        func(argv ...string) cli.Result                               // a tool; Err is set for a missing binary or a non-zero exit
	Dial       func(network, addr string, d time.Duration) (net.Conn, error) // the probe sockets (DNS over UDP, TCP connect)
	KeaDial    kea.Dialer                                                    // the Kea control socket
	Daemon     func() (string, error)                                        // the dmzd version, asked over the management socket; nil: no socket to use
	Doctor     func() []doctor.Finding                                       // the doctor's findings (local checks only)
}

// check is one entry of the table: its id, what it needs, and the function.
type check struct {
	id   string
	help string
	run  func(e *Env, m *model.Model, s *shared) Result
}

// shared is what several checks read once: the rendered files and the loaded ruleset.
type shared struct {
	rendered map[string]string
	nft      *nftState
	nftDone  bool
}

var table = []check{
	{"config", "the configuration loads and validates", nil}, // run by Run itself: it builds the model
	{"rules.rendered", "the nftables file on disk is what the config renders", checkRulesRendered},
	{"rules.loaded", "every rendered chain is loaded in table inet dmz, with rules", checkRulesLoaded},
	{"nat.loaded", "the loaded ruleset has the NAT rule the config renders", checkNatLoaded},
	{"services", "every service the config expects is active", checkServices},
	{"forward.sysctl", "IPv4 forwarding is on", checkForwarding},
	{"route.default", "there is a default route, and it uses the configured gateway", checkDefaultRoute},
	{"wan.gateway", "the WAN gateway answers (one ICMP echo to the next hop)", checkWanGateway},
	{"dns.answer", "the local resolver answers on each LAN address", checkDNS},
	{"dhcp.kea", "Kea answers on its control socket", checkKea},
	{"dhcp.socket", "a DHCP server socket (udp 67) is listening", checkDhcpSocket},
	{"daemon.api", "dmzd answers on its management socket", checkDaemon},
	{"api.lan", "the API port answers on the LAN address (when the api service is allowed)", checkAPILan},
	{"bgp.admitted", "every BGP neighbor has its admit rule (tcp 179) in the loaded input chain", checkBGPAdmitted},
	{"ha.state", "the HA role is known and the LAN VIP is where the role says", checkHA},
	{"time.sync", "the clock is synchronised (chronyc)", checkTime},
	{"doctor", "the dmzctl doctor findings: no defect", checkDoctor},
}

// IDs are the check ids in order.
func IDs() []string {
	out := make([]string, len(table))
	for i, c := range table {
		out[i] = c.id
	}
	return out
}

// Execute runs the named checks (all when ids is empty) and returns the results in table order. An unknown id is an error.
func Execute(e *Env, ids []string) ([]Result, error) {
	want := map[string]bool{}
	for _, id := range ids {
		known := false
		for _, c := range table {
			known = known || c.id == id
		}
		if !known {
			return nil, fmt.Errorf("unknown check %q (known: %s)", id, strings.Join(IDs(), ", "))
		}
		want[id] = true
	}
	m, merr := status.LoadModel(e.ConfigPath)
	if merr == nil {
		distro.Attach(m, e.rp) // R-APPLY-3
	}
	s := &shared{}
	var out []Result
	for _, c := range table {
		if len(want) > 0 && !want[c.id] {
			continue
		}
		switch {
		case c.id == "config":
			if merr != nil {
				first, _, _ := strings.Cut(merr.Error(), "\n")
				out = append(out, Result{c.id, Fail, first + " (run dmzctl validate)"})
			} else {
				out = append(out, Result{c.id, Pass, "valid"})
			}
		case merr != nil:
			out = append(out, Result{c.id, Skip, "needs a valid config"})
		default:
			r := c.run(e, m, s)
			r.ID = c.id
			out = append(out, r)
		}
	}
	return out, nil
}

// ExitCode is 1 when any check failed, else 0 (R-CLI-44).
func ExitCode(rs []Result) int {
	for _, r := range rs {
		if r.Outcome == Fail {
			return 1
		}
	}
	return 0
}

// NewEnv is the environment of the real process.
func NewEnv(c *cli.Ctx, configPath string) *Env {
	e := newEnv(c.Root(), configPath, c.ExecRaw)
	if c.Socket != "" && c.Root() == "" {
		sock := c.Socket
		e.Daemon = func() (string, error) { return daemonVersion(sock) }
	}
	return e
}

// NewDaemonEnv is the environment inside the daemon (R-CLI-47): the same checks, run by dmzd itself for `GET /v1/test`. It asks no socket for the version:
// the daemon is the one answering.
func NewDaemonEnv(root, configPath string) *Env {
	e := newEnv(root, configPath, func(timeout time.Duration, cmd apply.Cmd) cli.Result {
		c := cli.NewCtx("dmzd")
		return c.ExecRaw(timeout, cmd)
	})
	e.Daemon = func() (string, error) { return version.Version, nil }
	return e
}

func newEnv(root, configPath string, exec func(time.Duration, apply.Cmd) cli.Result) *Env {
	e := &Env{Root: root, ConfigPath: configPath, KeaDial: kea.Dial}
	e.Run = func(argv ...string) cli.Result { return exec(10*time.Second, apply.Cmd{Argv: argv}) }
	e.Dial = func(network, addr string, d time.Duration) (net.Conn, error) {
		return net.DialTimeout(network, addr, d)
	}
	// The doctor section: Diagnose only, with the lease-names reconcile trigger left out (that is a repair trigger, and this command changes nothing).
	e.Doctor = func() []doctor.Finding {
		return doctor.Diagnose(doctor.Env{Root: root, ConfigPath: configPath, PeerKeys: doctor.PeerKeysFrom(root, configPath),
			PeerShared: doctor.PeerSharedFrom(root, configPath), PeerZones: doctor.PeerZonesFrom(root, configPath), PeerFacts: doctor.PeerFactsFrom(root, configPath)})
	}
	return e
}

func daemonVersion(sock string) (string, error) {
	hc := &http.Client{Timeout: 3 * time.Second, Transport: &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{Timeout: 2 * time.Second}).DialContext(ctx, "unix", sock)
	}}}
	resp, err := hc.Get("http://dmzd/v1/version")
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GET /v1/version: HTTP %d", resp.StatusCode)
	}
	var v struct {
		Version string `json:"version"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&v)
	return v.Version, nil
}

// Run is `dmzctl test`.
func Run(c *cli.Ctx, a *cli.Args) int {
	rs, err := Execute(NewEnv(c, c.ConfigPath(a)), a.List("check"))
	if err != nil {
		fmt.Fprintf(c.Stderr, "%s test: %v\n", c.Prog, err)
		return 2
	}
	return Print(c, rs, a.Bool("json"))
}

// Print writes the results (human or JSON) and returns the exit status.
func Print(c *cli.Ctx, rs []Result, asJSON bool) int {
	code := ExitCode(rs)
	if asJSON {
		b, _ := json.MarshalIndent(map[string]any{"version": version.Version, "exit": code, "results": rs}, "", "  ")
		c.Printf("%s\n", b)
		return code
	}
	c.Printf("dmzctl test %s\n", version.Version)
	n := map[Outcome]int{}
	for _, r := range rs {
		tag := map[Outcome]string{Pass: "pass", Fail: "FAIL", Skip: "skip"}[r.Outcome]
		c.Printf("  %-5s %-16s %s\n", tag, r.ID, r.Text)
		n[r.Outcome]++
	}
	c.Printf("\n%d passed, %d failed, %d skipped\n", n[Pass], n[Fail], n[Skip])
	return code
}

// ---- helpers

func pass(f string, a ...any) Result { return Result{Outcome: Pass, Text: fmt.Sprintf(f, a...)} }
func fail(f string, a ...any) Result { return Result{Outcome: Fail, Text: fmt.Sprintf(f, a...)} }
func skip(f string, a ...any) Result { return Result{Outcome: Skip, Text: fmt.Sprintf(f, a...)} }

// missingTool reports a result that says the tool could not run (not a non-zero exit).
func missingTool(r cli.Result) bool {
	if r.Err == nil {
		return false
	}
	_, isExit := r.Err.(*cli.ExitError)
	return !isExit
}

func (e *Env) rp(p string) string { return paths.RP(e.Root, p) }

// ---- rules

func (s *shared) render(e *Env, m *model.Model) map[string]string {
	if s.rendered == nil {
		hooverlay.Attach(m, e.rp)
		distro.Attach(m, e.rp)
		s.rendered = map[string]string{}
		for _, f := range render.Render(m).Files {
			s.rendered[f.Path] = f.Content
		}
	}
	return s.rendered
}

// R-CLI-45 rules.rendered
func checkRulesRendered(e *Env, m *model.Model, s *shared) Result {
	want, ok := s.render(e, m)[paths.NftFile]
	if !ok {
		return skip("the config renders no %s", paths.NftFile)
	}
	got, err := os.ReadFile(e.rp(paths.NftFile))
	if err != nil {
		return fail("%s cannot be read (%v): the config was never applied", paths.NftFile, err)
	}
	if string(got) != want {
		return fail("%s differs from what the config renders: run dmzctl apply --check to see the change", paths.NftFile)
	}
	return pass("%s is what the config renders", paths.NftFile)
}

// nftState is table inet dmz as the kernel has it.
type nftState struct {
	err    string
	chains map[string]bool
	rules  int
	nat    bool
	leak   float64 // the R-NAT-8 counter nat_leak; -1 when the table has none
}

func (s *shared) loaded(e *Env) *nftState {
	if s.nftDone {
		return s.nft
	}
	s.nftDone = true
	st := &nftState{chains: map[string]bool{}, leak: -1}
	s.nft = st
	r := e.Run("nft", "-j", "list", "table", "inet", "dmz")
	if r.Err != nil {
		st.err = firstLine(r.Err.Error())
		return st
	}
	var doc struct {
		Nftables []map[string]json.RawMessage `json:"nftables"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &doc); err != nil {
		st.err = "nft answered with text that is not JSON"
		return st
	}
	for _, o := range doc.Nftables {
		if raw, ok := o["counter"]; ok {
			var c struct {
				Name    string  `json:"name"`
				Packets float64 `json:"packets"`
			}
			if json.Unmarshal(raw, &c) == nil && c.Name == natleak.Counter {
				st.leak = c.Packets
			}
		}
		if raw, ok := o["chain"]; ok {
			var ch struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(raw, &ch)
			st.chains[ch.Name] = true
		}
		if raw, ok := o["rule"]; ok {
			st.rules++
			var ru struct {
				Expr []map[string]json.RawMessage `json:"expr"`
			}
			_ = json.Unmarshal(raw, &ru)
			for _, x := range ru.Expr {
				if _, ok := x["masquerade"]; ok {
					st.nat = true
				}
				if _, ok := x["snat"]; ok {
					st.nat = true
				}
			}
		}
	}
	return st
}

func firstLine(s string) string { l, _, _ := strings.Cut(strings.TrimSpace(s), "\n"); return l }

// renderedChains are the chain names the rendered main-namespace table declares.
func renderedChains(text string) []string {
	var out []string
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "chain" && f[2] == "{" {
			out = append(out, f[1])
		}
	}
	return out
}

// R-CLI-45 rules.loaded
func checkRulesLoaded(e *Env, m *model.Model, s *shared) Result {
	want, ok := s.render(e, m)[paths.NftFile]
	if !ok {
		return skip("the config renders no %s", paths.NftFile)
	}
	st := s.loaded(e)
	if st.err != "" {
		return fail("table inet dmz is not loaded: %s", st.err)
	}
	var missing []string
	chains := renderedChains(want)
	for _, c := range chains {
		if !st.chains[c] {
			missing = append(missing, c)
		}
	}
	switch {
	case len(missing) > 0:
		return fail("chain(s) %s of the rendered ruleset are not loaded: run dmzctl apply", strings.Join(missing, ", "))
	case st.rules == 0:
		return fail("table inet dmz is loaded but holds no rules")
	}
	return pass("table inet dmz loaded: %d chains, %d rules", len(chains), st.rules)
}

// R-CLI-45 nat.loaded
func checkNatLoaded(e *Env, m *model.Model, s *shared) Result {
	want, ok := s.render(e, m)[paths.NftFile]
	if !ok || !(strings.Contains(want, "masquerade") || strings.Contains(want, " snat ")) {
		return skip("the rendered ruleset has no NAT rule")
	}
	st := s.loaded(e)
	if st.err != "" {
		return fail("table inet dmz is not loaded: %s", st.err)
	}
	if !st.nat {
		return fail("the config renders a NAT rule (masquerade or snat) but the loaded ruleset has none")
	}
	return natLeaks(e, m, st)
}

// natLeaks is the R-NAT-10 part of nat.loaded: a rule that exists does not translate a flow whose conntrack entry has no NAT (report-84). The live table
// must hold no entry that leaves the WAN from a LAN source without NAT (R-NAT-9's selection, read only), and the nat_leak counter says how many packets the
// guard dropped since the ruleset was loaded (R-NAT-8). Without conntrack only the counter is read.
func natLeaks(e *Env, m *model.Model, st *nftState) Result {
	scope, ok := natleak.ScopeOf(m)
	if !ok {
		return pass("a masquerade or snat rule is loaded")
	}
	run := func(_ context.Context, argv ...string) (string, error) {
		r := e.Run(argv...)
		return r.Stdout, r.Err
	}
	drops := ""
	if st.leak > 0 {
		drops = fmt.Sprintf("; the guard dropped %.0f packets with a LAN source after NAT since the ruleset was loaded (AL-NAT-1)", st.leak)
	}
	r, err := natleak.Find(context.Background(), run, scope)
	if err != nil {
		var ee *cli.ExitError
		if !errors.As(err, &ee) { // conntrack is not installed: the counter is all there is
			return pass("a masquerade or snat rule is loaded; conntrack is not installed, the table is not checked%s", drops)
		}
		return fail("a masquerade or snat rule is loaded, but the conntrack table cannot be read: %s", firstLine(err.Error()))
	}
	if len(r.Found) > 0 {
		return fail("%d conntrack entries leave %s with a LAN source and no NAT: %s; their packets are dropped (R-NAT-8): run dmzctl conn nat-heal (R-NAT-9)%s",
			len(r.Found), scope.Wan, r.Names(), drops)
	}
	return pass("a masquerade or snat rule is loaded; no conntrack entry leaves %s without NAT%s", scope.Wan, drops)
}

// ---- services, kernel, routes

// R-CLI-45 services
func checkServices(e *Env, m *model.Model, _ *shared) Result {
	units := status.ConfiguredUnits(m)
	argv := []string{"systemctl", "is-active"}
	for _, u := range units {
		argv = append(argv, u.Name)
	}
	r := e.Run(argv...)
	if missingTool(r) {
		return skip("%s", firstLine(r.Err.Error()))
	}
	states := strings.Fields(r.Stdout)
	var bad []string
	for i, u := range units {
		st := "unknown"
		if i < len(states) {
			st = states[i]
		}
		if st != "active" {
			bad = append(bad, u.Name+" "+st)
		}
	}
	if len(bad) > 0 {
		return fail("not active: %s", strings.Join(bad, ", "))
	}
	return pass("%d services active", len(units))
}

// R-CLI-45 forward.sysctl
func checkForwarding(e *Env, m *model.Model, _ *shared) Result {
	b, err := os.ReadFile(e.rp("/proc/sys/net/ipv4/ip_forward"))
	if err != nil {
		return skip("net.ipv4.ip_forward is not readable")
	}
	if strings.TrimSpace(string(b)) != "1" {
		return fail("net.ipv4.ip_forward is %s: the box does not forward", strings.TrimSpace(string(b)))
	}
	return pass("net.ipv4.ip_forward = 1")
}

type route struct {
	Dst     string `json:"dst"`
	Gateway string `json:"gateway"`
	Dev     string `json:"dev"`
}

func defaultRoutes(e *Env) ([]route, error) {
	r := e.Run("ip", "-j", "route", "show", "default")
	if r.Err != nil {
		return nil, fmt.Errorf("%s", firstLine(r.Err.Error()))
	}
	var rs []route
	if err := json.Unmarshal([]byte(r.Stdout), &rs); err != nil {
		return nil, fmt.Errorf("ip answered with text that is not JSON")
	}
	return rs, nil
}

// R-CLI-45 route.default
func checkDefaultRoute(e *Env, m *model.Model, _ *shared) Result {
	if m.Wan == nil {
		return skip("the config has no WAN")
	}
	rs, err := defaultRoutes(e)
	if err != nil {
		return skip("%v", err)
	}
	if len(rs) == 0 {
		return fail("no IPv4 default route")
	}
	if m.Wan.Gateway == nil {
		return pass("default route via %s dev %s", rs[0].Gateway, rs[0].Dev)
	}
	for _, r := range rs {
		if r.Gateway == m.Wan.Gateway.String() {
			return pass("default route via %s dev %s", r.Gateway, r.Dev)
		}
	}
	return fail("the default route is via %s, the config says %s", rs[0].Gateway, m.Wan.Gateway)
}

// R-CLI-46 wan.gateway
func checkWanGateway(e *Env, m *model.Model, _ *shared) Result {
	if m.Wan == nil {
		return skip("the config has no WAN")
	}
	if m.Ha != nil && m.Ha.Shared != nil {
		if b, err := os.ReadFile(e.rp(paths.HAStateFile)); err != nil || strings.TrimSpace(string(b)) != "MASTER" {
			return skip("shared-WAN standby: the WAN port is not ours until takeover")
		}
	}
	gw := ""
	if m.Wan.Gateway != nil {
		gw = m.Wan.Gateway.String()
	} else if rs, err := defaultRoutes(e); err == nil && len(rs) > 0 {
		gw = rs[0].Gateway
	}
	if gw == "" {
		return skip("no WAN gateway known (configured or on the default route)")
	}
	if r := e.Run("ping", "-c", "1", "-W", "2", gw); r.Err == nil {
		return pass("%s answers ICMP", gw)
	} else if missingTool(r) {
		return skip("%s", firstLine(r.Err.Error()))
	}
	// A gateway may drop ICMP: its answer to ARP is the proof that it is there.
	if n := e.Run("ip", "-j", "neigh", "show", gw); n.Err == nil {
		var ns []struct {
			Lladdr string   `json:"lladdr"`
			State  []string `json:"state"`
		}
		if json.Unmarshal([]byte(n.Stdout), &ns) == nil {
			for _, x := range ns {
				if x.Lladdr != "" && !contains(x.State, "FAILED") && !contains(x.State, "INCOMPLETE") {
					return pass("%s answers ARP (%s) but not ICMP", gw, x.Lladdr)
				}
			}
		}
	}
	return fail("%s does not answer (no ICMP echo reply, no neighbour entry)", gw)
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

// ---- DNS, DHCP, API

// dnsProbe is a UDP query for localhost. A: the resolver answers it itself, so it reaches no upstream server. Any answer with a response code of NOERROR or
// NXDOMAIN shows the service is there.
func dnsProbe(e *Env, addr string) error {
	conn, err := e.Dial("udp", net.JoinHostPort(addr, "53"), 2*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	q := []byte{0x64, 0x6d, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 9, 'l', 'o', 'c', 'a', 'l', 'h', 'o', 's', 't', 0, 0, 1, 0, 1}
	if _, err := conn.Write(q); err != nil {
		return err
	}
	buf := make([]byte, 512)
	n, err := conn.Read(buf)
	if err != nil {
		return fmt.Errorf("no answer (%v)", err)
	}
	if n < 12 || binary.BigEndian.Uint16(buf[0:2]) != 0x646d || buf[2]&0x80 == 0 {
		return fmt.Errorf("the answer is not a DNS response to the query")
	}
	if rc := buf[3] & 0x0f; rc != 0 && rc != 3 {
		return fmt.Errorf("response code %d", rc)
	}
	return nil
}

// R-CLI-46 dns.answer
func checkDNS(e *Env, m *model.Model, _ *shared) Result {
	var bad, ok []string
	for _, l := range m.Lans {
		if !l.Dns.Enabled || l.Addr == nil {
			continue
		}
		a := l.Addr.Addr.String()
		if err := dnsProbe(e, a); err != nil {
			bad = append(bad, a+": "+err.Error())
		} else {
			ok = append(ok, a)
		}
	}
	switch {
	case len(bad) > 0:
		return fail("the resolver does not answer on %s", strings.Join(bad, "; "))
	case len(ok) == 0:
		return skip("DNS is not enabled on any LAN")
	}
	return pass("the resolver answers on %s", strings.Join(ok, ", "))
}

// R-CLI-46 dhcp.kea
func checkKea(e *Env, m *model.Model, _ *shared) Result {
	if len(m.DhcpLans()) == 0 {
		return skip("DHCP is not enabled on any LAN")
	}
	k := &kea.Client{Path: e.rp(paths.KeaSocket), Dial: e.KeaDial, Timeout: 3 * time.Second}
	if _, err := k.Command("status-get", nil); err != nil {
		return fail("%v", err)
	}
	return pass("Kea answers status-get on %s", paths.KeaSocket)
}

// R-CLI-46 dhcp.socket
func checkDhcpSocket(e *Env, m *model.Model, _ *shared) Result {
	if len(m.DhcpLans()) == 0 {
		return skip("DHCP is not enabled on any LAN")
	}
	r := e.Run("ss", "-H", "-l", "-n", "-u")
	if missingTool(r) {
		return skip("%s", firstLine(r.Err.Error()))
	}
	for _, l := range strings.Split(r.Stdout, "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && strings.HasSuffix(f[3], ":67") {
			return pass("udp %s is bound", f[3])
		}
	}
	return fail("nothing listens on udp 67")
}

// R-CLI-46 daemon.api
func checkDaemon(e *Env, _ *model.Model, _ *shared) Result {
	if e.Daemon == nil {
		return skip("no management socket to use here")
	}
	v, err := e.Daemon()
	if err != nil {
		return fail("dmzd does not answer on its management socket: %v", err)
	}
	return pass("dmzd %s answers on its management socket", v)
}

// R-CLI-46 api.lan: only a TCP connect, no request, no token.
func checkAPILan(e *Env, m *model.Model, _ *shared) Result {
	if m.API != nil { // R-API-14: api.listen names the address; dmzd binds it by itself, so a failure is dmzd's or the address's (not up yet)
		conn, err := e.Dial("tcp", m.API.Listen, 3*time.Second)
		if err != nil {
			return fail("nothing accepts a connection on %s (api.listen): journalctl -u dmzd says why", m.API.Listen)
		}
		_ = conn.Close()
		return pass("%s accepts a connection (api.listen)", m.API.Listen)
	}
	if !contains(m.Firewall.LanToLocal, "api") || len(m.Lans) == 0 || m.Lans[0].Addr == nil {
		return skip("the api service is not allowed from the LAN (firewall.lan_to_local)")
	}
	addr := net.JoinHostPort(m.Lans[0].Addr.Addr.String(), "8443")
	conn, err := e.Dial("tcp", addr, 3*time.Second)
	if err != nil {
		return fail("nothing accepts a connection on %s: set api.listen: %s in dmzd.yml (schema 2; R-API-14), then apply", addr, addr)
	}
	_ = conn.Close()
	return pass("%s accepts a connection", addr)
}

// ---- HA

// R-CLI-46 ha.state
func checkHA(e *Env, m *model.Model, _ *shared) Result {
	if m.Ha == nil {
		return skip("HA is not enabled")
	}
	b, err := os.ReadFile(e.rp(paths.HAStateFile))
	if err != nil {
		return fail("no VRRP state file (%s): keepalived has not reported", paths.HAStateFile)
	}
	state := strings.TrimSpace(string(b))
	if state != "MASTER" && state != "BACKUP" {
		return fail("VRRP state %q", state)
	}
	r := e.Run("ip", "-j", "addr")
	if r.Err != nil {
		return fail("role %s; the VIP cannot be checked: %s", state, firstLine(r.Err.Error()))
	}
	var links []struct {
		Ifname   string `json:"ifname"`
		AddrInfo []struct {
			Local string `json:"local"`
		} `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &links); err != nil {
		return fail("role %s; ip answered with text that is not JSON", state)
	}
	vip := m.Ha.VipLan.Addr.String()
	at := ""
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Local == vip {
				at = l.Ifname
			}
		}
	}
	switch {
	case state == "MASTER" && at == "":
		return fail("role MASTER but the LAN VIP %s is on no interface", vip)
	case state == "BACKUP" && at != "":
		return fail("role BACKUP but the LAN VIP %s is on %s", vip, at)
	case state == "MASTER":
		return pass("role MASTER, LAN VIP %s on %s", vip, at)
	}
	return pass("role BACKUP, LAN VIP %s not here", vip)
}

// ---- time, doctor

// maxOffset is the clock error that still counts as synchronised.
const maxOffset = 1.0

// R-CLI-46 time.sync
func checkTime(e *Env, _ *model.Model, _ *shared) Result {
	r := e.Run("chronyc", "tracking")
	if missingTool(r) {
		return skip("chronyc is not installed")
	}
	if r.Err != nil {
		return fail("chronyc tracking: %s", firstLine(r.Err.Error()))
	}
	leap, offset := "", -1.0
	for _, l := range strings.Split(r.Stdout, "\n") {
		k, v, ok := strings.Cut(l, ":")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		switch strings.TrimSpace(k) {
		case "Leap status":
			leap = v
		case "System time":
			if f := strings.Fields(v); len(f) > 0 {
				offset, _ = strconv.ParseFloat(f[0], 64)
			}
		}
	}
	switch {
	case leap != "Normal":
		return fail("chrony reports leap status %q: the clock is not synchronised", leap)
	case offset > maxOffset:
		return fail("the clock is %.3f s off the NTP time", offset)
	}
	return pass("synchronised, %.6f s off", max(offset, 0))
}

// R-CLI-46 doctor
func checkDoctor(e *Env, _ *model.Model, _ *shared) Result {
	if e.Doctor == nil {
		return skip("not available")
	}
	var defects []string
	nWarn := 0
	fs := e.Doctor()
	for _, f := range fs {
		switch f.Level {
		case doctor.Defect:
			defects = append(defects, f.Check)
		case doctor.Warn:
			nWarn++
		}
	}
	if len(defects) > 0 {
		return fail("%d defect(s): %s (run dmzctl doctor)", len(defects), strings.Join(defects, ", "))
	}
	return pass("%d findings, no defect, %d warning(s)", len(fs), nWarn)
}

// R-CLI-45 bgp.admitted (Q-RTG-2): the loaded input chain holds the rule render.BGPAdmitRule derives for each neighbor that is not connect_only; without it the neighbor can
// only be reached from this side (a one-legged session).
func checkBGPAdmitted(e *Env, m *model.Model, _ *shared) Result {
	if m.Routing == nil || m.Routing.BGP == nil {
		return skip("routing.bgp is not configured")
	}
	r := e.Run("nft", "list", "chain", "inet", "dmz", "input")
	if missingTool(r) {
		return skip("%s", firstLine(r.Err.Error()))
	}
	if r.Err != nil {
		return fail("the input chain of table inet dmz cannot be read: %s", firstLine(r.Err.Error()))
	}
	var missing []string
	n := 0
	for _, nb := range m.Routing.BGP.Neighbors {
		if nb.ConnectOnly {
			continue
		}
		n++
		dev := m.NeighborDev(nb)
		if dev == "" || !strings.Contains(r.Stdout, render.BGPAdmitRule(dev, nb.Address)) {
			missing = append(missing, fmt.Sprintf("%s (%s)", nb.Name, nb.Address))
		}
	}
	if len(missing) > 0 {
		return fail("no rule admits tcp 179 from %s: the session can only be opened from this side (run dmzctl apply)", strings.Join(missing, ", "))
	}
	if n == 0 {
		return skip("every neighbor is connect_only: nothing is admitted inbound")
	}
	return pass("%d BGP neighbor(s) admitted on tcp 179", n)
}
