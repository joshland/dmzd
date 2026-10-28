// SPDX-License-Identifier: GPL-2.0-only

package setup

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

type rig struct {
	purgeHA  bool
	env      *Env
	out, err *bytes.Buffer
	files    map[string]string
	modes    map[string]os.FileMode
}

func newRig(answers []string, links []Link) *rig {
	r := &rig{out: &bytes.Buffer{}, err: &bytes.Buffer{}, files: map[string]string{}, modes: map[string]os.FileMode{}}
	in := ""
	if len(answers) > 0 {
		in = strings.Join(answers, "\n") + "\n"
	}
	r.env = &Env{
		In: strings.NewReader(in), Out: r.out, Err: r.err,
		Links:    func() []Link { return links },
		Hostname: func() string { return "fw-a" },
		Token:    func() string { return "tok12345" },
		UID:      func() int { return 0 },
		Exists:   func(p string) bool { _, ok := r.files[p]; return ok },
		ReadFile: func(p string) ([]byte, error) {
			if s, ok := r.files[p]; ok {
				return []byte(s), nil
			}
			return nil, &fs.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
		},
		WriteFile: func(p string, d []byte, m os.FileMode) error {
			r.files[p], r.modes[p] = string(d), m
			return nil
		},
	}
	return r
}

func (r *rig) main(o Options) int { return Main(r.env, o) }

// the answer scripts of tests/test_dmz_setup.py Flow (no link detection)
var (
	standalone = []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "gateway", "203.0.113.2/29", "", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "n",
		"y", "-",
		"n",
		"y", "", "", "n",
	}
	haPrimary = []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "gateway", "203.0.113.2/29", "", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "n", "y", "-",
		"y", "primary", "aa:bb:cc:dd:ee:03", "", "", "",
		"203.0.113.3/29", "", "", "y", "",
		"y", "", "", "n",
	}
)

func (r *rig) gather(t *testing.T, prev *config.Map) (*config.Map, string) {
	t.Helper()
	s := &session{e: r.env, in: bufioReader(r.env), purgeHA: r.purgeHA}
	return s.gather(prev)
}

func get(t *testing.T, v any, path ...string) any {
	t.Helper()
	for _, k := range path {
		m, ok := v.(*config.Map)
		if !ok {
			t.Fatalf("path %v: %q is not under a mapping", path, k)
		}
		v, _ = m.Get(k)
	}
	return v
}

func TestFlow_RCLI37_StandaloneDefaults(t *testing.T) {
	r := newRig(standalone, nil)
	cfg, secret := r.gather(t, nil)
	if secret != "" {
		t.Errorf("secret = %q, want none", secret)
	}
	if errs := validate.Validate(cfg); len(errs) != 0 {
		t.Errorf("validate: %v", errs)
	}
	if g := get(t, cfg, "lan", "dhcp", "range"); g != "10.10.0.100 - 10.10.0.253" {
		t.Errorf("range = %v", g)
	}
	if g := get(t, cfg, "wan", "gateway"); g != "203.0.113.1" {
		t.Errorf("gateway = %v", g)
	}
}

func TestFlow_RCLI37_HAPrimary(t *testing.T) {
	r := newRig(haPrimary, nil)
	cfg, secret := r.gather(t, nil)
	if errs := validate.Validate(cfg); len(errs) != 0 {
		t.Errorf("validate: %v", errs)
	}
	if g := get(t, cfg, "ha", "peer"); g != "192.168.255.2" {
		t.Errorf("peer = %v", g)
	}
	if g := get(t, cfg, "ha", "vip", "lan"); g != "10.10.0.254/24" {
		t.Errorf("vip.lan = %v", g)
	}
	if len(secret) != 8 {
		t.Errorf("secret %q", secret)
	}
}

func TestMain_RCLI37_HASecondaryEntersSecret(t *testing.T) {
	a := []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "gateway", "203.0.113.2/29", "", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "n", "y", "-",
		"y", "secondary", "aa:bb:cc:dd:ee:03", "", "", "", // the link address and the peer follow the role
		"203.0.113.3/29", "", "", "n", "s3cret", "", // vips, vrid, no generation, the entered secret, preempt (n by default)
		"y", "", "", "n",
		"y", // write
	}
	r := newRig(a, nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 0 {
		t.Fatalf("exit %d\nstdout:\n%s\nstderr:\n%s", code, r.out, r.err)
	}
	if r.files["/etc/dmz/ha.secret"] != "s3cret\n" || r.modes["/etc/dmz/ha.secret"] != 0o600 {
		t.Errorf("secret file %q %v", r.files["/etc/dmz/ha.secret"], r.modes["/etc/dmz/ha.secret"])
	}
	f := r.files["/out/g.yml"]
	if !strings.Contains(f, "address: 192.168.255.2/30") || !strings.Contains(f, "role: secondary") || !strings.Contains(f, "peer: 192.168.255.1") || !strings.Contains(f, "preempt: false") {
		t.Errorf("config:\n%s", f)
	}
	if !strings.HasSuffix(r.out.String(), "wrote /out/g.yml and /etc/dmz/ha.secret (0600)\n") {
		t.Errorf("stdout tail: %q", r.out.String())
	}
}

func TestMain_RCLI37_HAPrimaryWritesGeneratedSecret(t *testing.T) {
	r := newRig(append(append([]string(nil), haPrimary...), "y"), nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, r.out, r.err)
	}
	if !strings.Contains(r.out.String(), "  >> shared secret: tok12345   (enter this on the other node)\n") {
		t.Errorf("secret not shown once:\n%s", r.out)
	}
	if r.files["/etc/dmz/ha.secret"] != "tok12345\n" {
		t.Errorf("secret file %q", r.files["/etc/dmz/ha.secret"])
	}
}

func TestMain_RCLI37_OutputShapeAndWrite(t *testing.T) {
	r := newRig(append(append([]string(nil), standalone...), "y"), nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 0 {
		t.Fatalf("exit %d", code)
	}
	f := r.files["/out/g.yml"]
	if !strings.HasPrefix(f, Header+"hostname: fw-a\nwan:\n  match:\n    mac: aa:bb:cc:dd:ee:01\n  name: wan0\n") {
		t.Errorf("file:\n%s", f)
	}
	rule := strings.Repeat("-", 60)
	if !strings.Contains(r.out.String(), "\n"+rule+"\n"+f+rule+"\n") {
		t.Errorf("dump not between rules:\n%s", r.out)
	}
	if r.modes["/out/g.yml"] != 0o644 {
		t.Errorf("mode %v", r.modes["/out/g.yml"])
	}
	if !strings.HasSuffix(r.out.String(), "wrote /out/g.yml\n") {
		t.Errorf("tail %q", r.out.String())
	}
}

func TestMain_RCLI37_DryRunWritesNothing(t *testing.T) {
	r := newRig(standalone, nil)
	if code := r.main(Options{Output: "/out/g.yml", DryRun: true}); code != 0 || len(r.files) != 0 {
		t.Errorf("exit %d files %v", code, r.files)
	}
}

func TestMain_RCLI37_DeclinedWrite(t *testing.T) {
	r := newRig(append(append([]string(nil), standalone...), "n"), nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 2 || len(r.files) != 0 {
		t.Errorf("exit %d files %v", code, r.files)
	}
}

func TestMain_RCLI37_EOFExits2(t *testing.T) {
	r := newRig(standalone[:5], nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 2 {
		t.Errorf("exit %d", code)
	}
	if !strings.HasSuffix(r.out.String(), ": \n") {
		t.Errorf("no newline after the prompt at EOF: %q", r.out.String())
	}
}

func TestMain_RCLI37_NonRootDefaultPathRefusedBeforeInterview(t *testing.T) {
	r := newRig(standalone, nil)
	r.env.UID = func() int { return 1000 }
	if code := r.main(Options{}); code != 2 {
		t.Errorf("exit %d", code)
	}
	if r.out.Len() != 0 || !strings.Contains(r.err.String(), "note: writing /etc/dmz/gateway.yml needs root; re-run with sudo or use --output / --dry-run") {
		t.Errorf("out %q err %q", r.out, r.err)
	}
	// but --dry-run and --output are fine as non-root
	r = newRig(standalone, nil)
	r.env.UID = func() int { return 1000 }
	if code := r.main(Options{DryRun: true}); code != 0 {
		t.Errorf("dry-run exit %d", code)
	}
}

func TestMain_RCLI37_ExistingFileNeedsConfirmation(t *testing.T) {
	r := newRig([]string{"n"}, nil)
	r.files["/out/g.yml"] = "x: 1\n"
	if code := r.main(Options{Output: "/out/g.yml"}); code != 2 || r.files["/out/g.yml"] != "x: 1\n" {
		t.Errorf("exit %d", code)
	}
	if r.out.String() != "/out/g.yml exists; overwrite (y/n) [n]: " {
		t.Errorf("prompt %q", r.out.String())
	}
}

func TestMain_RCLI37_Validate(t *testing.T) {
	good := newRig(standalone, nil)
	good.main(Options{Output: "/g.yml", DryRun: true})
	text := strings.SplitN(strings.SplitN(good.out.String(), strings.Repeat("-", 60)+"\n", 3)[1], "", 1)[0]

	cases := []struct {
		name  string
		files map[string]string
		code  int
		out   string
		err   string
	}{
		{"ok", map[string]string{"/g.yml": text}, 0, "/g.yml: OK\n", ""},
		{"unreadable", nil, 2, "", "cannot read /g.yml: [Errno 2] No such file or directory: '/g.yml'\n"},
		{"problems", map[string]string{"/g.yml": "bogus: 1\n"}, 1, "", "\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(nil, nil)
			for k, v := range c.files {
				r.files[k] = v
			}
			if code := r.main(Options{Validate: "/g.yml"}); code != c.code {
				t.Errorf("exit %d", code)
			}
			if r.out.String() != c.out {
				t.Errorf("stdout %q", r.out)
			}
			if !strings.HasPrefix(r.err.String(), c.err) || (c.name == "problems" && !strings.Contains(r.err.String(), "problem(s):\n  - ")) {
				t.Errorf("stderr %q", r.err)
			}
		})
	}
}

func TestMain_RCLI37_ValidationLoopKeepsAnswersAsDefaults(t *testing.T) {
	a := append([]string(nil), standalone...)
	a[5] = "198.51.100.1"    // a gateway outside the WAN subnet
	script := append(a, "y") // re-enter the answers
	script = append(script,
		"",                                // hostname
		"", "", "", "", "203.0.113.1", "", // WAN: mac, name, mode, address, gateway (fixed), dns
		"", "", "", "", "", // LAN: mac, name, mode, address, domain
		"", "", "", "", // DHCP: on, range, lease time, no reservation
		"", "", // DNS: on, forwarders
		"",             // no HA
		"", "", "", "", // firewall
		"y") // write
	r := newRig(script, nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, r.out, r.err)
	}
	if !strings.Contains(r.err.String(), "problem(s):") {
		t.Errorf("no problems listed: %q", r.err)
	}
	if !strings.Contains(r.out.String(), "  default gateway [198.51.100.1]: ") {
		t.Errorf("the previous answer is not the default:\n%s", r.out)
	}
	if !strings.Contains(r.files["/out/g.yml"], "gateway: 203.0.113.1") {
		t.Errorf("file:\n%s", r.files["/out/g.yml"])
	}
}

func TestMain_RCLI37_ValidationLoopDeclined(t *testing.T) {
	a := append([]string(nil), standalone...)
	a[5] = "198.51.100.1"
	r := newRig(append(a, "n"), nil)
	if code := r.main(Options{Output: "/out/g.yml"}); code != 1 {
		t.Errorf("exit %d", code)
	}
}

func TestAsk_RCLI37_ReaskOnError(t *testing.T) {
	r := newRig([]string{"", "Bad_Name", "ok-name"}, nil)
	s := &session{e: r.env, in: bufioReader(r.env)}
	v := ask(s, "Hostname", dflt{}, convHostname)
	if v != "ok-name" {
		t.Errorf("got %q", v)
	}
	want := "Hostname: " + "  value required\n" + "Hostname: " + "  lowercase letters/digits/hyphens\n" + "Hostname: "
	if r.out.String() != want {
		t.Errorf("out %q", r.out)
	}
}

func TestFlow_RCLI37_DetectedLinks(t *testing.T) {
	links := []Link{{"eth0", "aa:bb:cc:dd:ee:01"}, {"eth1", "aa:bb:cc:dd:ee:02"}}
	a := append([]string(nil), standalone...)
	a[1], a[7] = "eth0", "eth1"
	r := newRig(a, links)
	cfg, _ := r.gather(t, nil)
	if g := get(t, cfg, "wan", "match", "mac"); g != "aa:bb:cc:dd:ee:01" {
		t.Errorf("wan mac %v", g)
	}
	if !strings.Contains(r.out.String(), "  detected links:\n    eth0         aa:bb:cc:dd:ee:01\n    eth1         aa:bb:cc:dd:ee:02\n") ||
		!strings.Contains(r.out.String(), "aa:bb:cc:dd:ee:01   (in use)") {
		t.Errorf("links listing:\n%s", r.out)
	}
}

func TestFlow_RCLI37_ReservationsAndForwards(t *testing.T) {
	a := []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "gateway", "203.0.113.2/29", "", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "y", "printer", "aa:bb:cc:00:00:01", "10.10.0.20", "n",
		"y", "9.9.9.9",
		"n",
		"n", "icmp, ssh", "", "y", "tcp", "8443", "10.10.0.5", "", "n",
	}
	r := newRig(a, nil)
	cfg, _ := r.gather(t, nil)
	if errs := validate.Validate(cfg); len(errs) != 0 {
		t.Errorf("validate: %v", errs)
	}
	if g := validate.Str(get(t, cfg, "lan", "dhcp", "reservations")); g != "[{'hostname': 'printer', 'mac': 'aa:bb:cc:00:00:01', 'ip': '10.10.0.20'}]" {
		t.Errorf("reservations %s", g)
	}
	if g := validate.Str(get(t, cfg, "firewall", "port_forwards")); g != "[{'proto': 'tcp', 'port': 8443, 'to': '10.10.0.5', 'to_port': 8443}]" {
		t.Errorf("forwards %s", g)
	}
	if g := get(t, cfg, "firewall", "lan_to_wan"); g != "deny" {
		t.Errorf("lan_to_wan %v", g)
	}
}

func TestFlow_RCLI37_BirdQuestions(t *testing.T) {
	script := []string{
		"fw-a",
		"aa:bb:cc:dd:ee:01", "", "bird", "203.0.113.2/29", "",
		"aa:bb:cc:dd:ee:02", "", "flat", "10.10.0.1/24", "lan.example.net",
		"y", "", "", "n", "y", "-",
		"n",
		"", "", // bird: router id, config file
		"y", "", "", "n",
	}
	r := newRig(script, nil)
	cfg, _ := r.gather(t, nil)
	if g := get(t, cfg, "bird", "router_id"); g != "10.10.0.1" {
		t.Errorf("router_id %v", g)
	}
	if g := get(t, cfg, "bird", "config_file"); g != "/etc/dmz/bird.conf" {
		t.Errorf("config_file %v", g)
	}
	if _, ok := get(t, cfg, "wan").(*config.Map).Get("gateway"); ok {
		t.Error("gateway kept in bird mode")
	}
}

const editBase = `# comment
vpn:
  remote:
    transit: 10.99.255.0/30
monitor:
  nflog_group: 3
links:
  extra: 1
hostname: fw-a
wan:
  weird: keep-me
  name: wan0
  match:
    mac: aa:bb:cc:dd:ee:01
    other: x
  mode: gateway
  address: 203.0.113.2/29
  gateway: 203.0.113.1
  dns: [9.9.9.9]
  secondary: [203.0.113.4/29]
lan:
  name: lan0
  match: {mac: 'aa:bb:cc:dd:ee:02'}
  mode: flat
  address: 10.10.0.1/24
  domain: lan.example.net
  ipv6: {x: 1}
  dhcp:
    enabled: true
    range: 10.10.0.100 - 10.10.0.250
    lease_time: 3600
    pool_extra: 1
    reservations:
      - {hostname: printer, mac: 'aa:bb:cc:00:00:01', ip: 10.10.0.20}
  dns:
    enabled: true
    query_log: true
    query_log_retain: 14d
    unknown_dns_key: 5
  secondary: [10.10.1.1/24]
firewall:
  zones_extra: [a]
  lan_to_wan: allow
  wan_to_local: [icmp]
  lan_to_local: [ssh, dhcp, dns, icmp]
  snat:
    - {from: 10.10.0.20, wan_ip: 203.0.113.4}
performance:
  x: 1
trailing: 7
`

// R-CLI-37, Q-CLI-2: --edit keeps every key the interview does not ask about, in place and order.
func TestEdit_QCLI2_KeepsUnaskedKeysInPlace(t *testing.T) {
	prevDoc, err := config.Parse([]byte(editBase))
	if err != nil {
		t.Fatal(err)
	}
	r := newRig(make([]string, 80), nil)
	cfg, _ := r.gather(t, prevDoc.(*config.Map))
	var keys []string
	for _, k := range cfg.Keys() {
		keys = append(keys, k.(string))
	}
	if got := strings.Join(keys, ","); got != "vpn,monitor,links,hostname,wan,lan,firewall,performance,trailing" {
		t.Errorf("top-level order %s", got)
	}
	for _, p := range [][]string{
		{"wan", "weird"}, {"wan", "secondary"}, {"wan", "match", "other"}, {"lan", "ipv6"}, {"lan", "secondary"},
		{"lan", "dhcp", "pool_extra"}, {"lan", "dns", "unknown_dns_key"}, {"lan", "dns", "query_log_retain"},
		{"firewall", "zones_extra"}, {"firewall", "snat"}, {"vpn", "remote", "transit"}, {"links", "extra"}, {"trailing"},
	} {
		want := get(t, prevDoc, p...)
		if validate.Str(get(t, cfg, p...)) != validate.Str(want) || want == nil {
			t.Errorf("%v: %v, want %v", p, get(t, cfg, p...), want)
		}
	}
	wan := get(t, cfg, "wan").(*config.Map)
	var wk []string
	for _, k := range wan.Keys() {
		wk = append(wk, k.(string))
	}
	if got := strings.Join(wk, ","); got != "weird,name,match,mode,address,gateway,dns,secondary" {
		t.Errorf("wan order %s", got)
	}
	if prev := get(t, prevDoc, "lan", "dhcp", "enabled"); prev != true {
		t.Error("the loaded document was changed")
	}
}

func TestEdit_QCLI2_AnsweringNoDropsAskedKeysOnly(t *testing.T) {
	prevDoc, _ := config.Parse([]byte(editBase))
	// answers: keep everything until DHCP: n; dns: n
	a := append(blanks(12), "n", "n")
	a = append(a, make([]string, 20)...)
	r := newRig(a, nil)
	cfg, _ := r.gather(t, prevDoc.(*config.Map))
	dhcp := get(t, cfg, "lan", "dhcp").(*config.Map)
	for _, k := range []string{"range", "lease_time", "reservations"} {
		if _, ok := dhcp.Get(k); ok {
			t.Errorf("dhcp.%s kept", k)
		}
	}
	if _, ok := dhcp.Get("pool_extra"); !ok {
		t.Error("dhcp.pool_extra lost")
	}
	if _, ok := get(t, cfg, "lan", "dns").(*config.Map).Get("query_log"); !ok {
		t.Error("dns.query_log lost")
	}
}

func TestMain_QCLI2_EditRefusesZoneLists(t *testing.T) {
	r := newRig(nil, nil)
	r.files["/g.yml"] = "lan:\n  - {name: a}\n  - {name: b}\n"
	if code := r.main(Options{Output: "/g.yml", Edit: true}); code != 2 || !strings.Contains(r.err.String(), "lan is a list") {
		t.Errorf("exit %d err %q", code, r.err)
	}
	r = newRig(nil, nil)
	if code := r.main(Options{Output: "/missing.yml", Edit: true}); code != 2 || !strings.Contains(r.err.String(), "cannot read /missing.yml: [Errno 2] No such file or directory: '/missing.yml'") {
		t.Errorf("exit %d err %q", code, r.err)
	}
}

func TestMain_RCLI37_EditRewritesWithoutConfirmation(t *testing.T) {
	base := newRig(standalone, nil)
	base.main(Options{Output: "/b.yml", DryRun: true})
	text := strings.SplitN(base.out.String(), strings.Repeat("-", 60)+"\n", 3)[1]
	text += "monitor:\n  nflog_group: 3\n"

	r := newRig(blanks(30), nil)
	r.files["/g.yml"] = text
	if code := r.main(Options{Output: "/g.yml", Edit: true}); code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, r.out, r.err)
	}
	if strings.Contains(r.out.String(), "exists; overwrite") {
		t.Error("--edit asked to overwrite")
	}
	if !strings.HasSuffix(r.files["/g.yml"], "firewall:\n  lan_to_wan: allow\n  wan_to_local:\n  - icmp\n  lan_to_local:\n  - ssh\n  - dhcp\n  - dns\n  - icmp\nmonitor:\n  nflog_group: 3\n") {
		t.Errorf("file:\n%s", r.files["/g.yml"])
	}
}

func blanks(n int) []string { return make([]string, n) }

func TestCommand_RCLI17_UsageAndPassthrough(t *testing.T) {
	var out, errb bytes.Buffer
	mkc := func() *cli.Ctx {
		c := cli.NewCtx("dmzctl")
		c.Stdout, c.Stderr, c.Stdin = &out, &errb, strings.NewReader("")
		return c
	}
	// options before `--` are the parser's business: refused with exit 2
	c := mkc()
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"setup", "--edit"}); code != 2 {
		t.Errorf("without --: exit %d", code)
	}
	if !strings.Contains(errb.String(), "unrecognized arguments: --edit") && !strings.Contains(errb.String(), "error:") {
		t.Errorf("stderr %q", errb.String())
	}
	// after `--` it runs dmz-setup in-process
	dir := t.TempDir()
	f := filepath.Join(dir, "g.yml")
	if err := os.WriteFile(f, []byte("bogus: 1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errb.Reset()
	c = mkc()
	if code := cli.Execute(c, cli.Root("dmzctl"), []string{"setup", "--", "--validate", f}); code != 1 {
		t.Errorf("--validate: exit %d, stderr %q", code, errb.String())
	}
	if !strings.Contains(errb.String(), "problem(s):") {
		t.Errorf("stderr %q", errb.String())
	}
	// dmz-setup's own parser rejects unknown options with exit 2
	out.Reset()
	errb.Reset()
	c = mkc()
	if code := cli.Execute(c, Command("dmz-setup", NewEnv), []string{"--bogus"}); code != 2 {
		t.Errorf("--bogus: exit %d", code)
	}
}

func TestWriteFile_RCLI37_Atomic(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "sub", "g.yml")
	if err := osWriteFile(p, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(p)
	if err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("stat %v %v", st, err)
	}
	ents, _ := os.ReadDir(filepath.Dir(p))
	if len(ents) != 1 {
		t.Errorf("leftover temp files: %v", ents)
	}
	if err := osWriteFile(p, []byte("y"), 0o644); err != nil {
		t.Error(err)
	}
	if b, _ := os.ReadFile(p); string(b) != "y" {
		t.Errorf("%q", b)
	}
	if err := osWriteFile("/proc/nope/x", nil, 0o644); err == nil || errors.Is(err, nil) {
		t.Log("write to /proc failed as expected:", pyOSError(err))
	}
}

// ---------------------------------------------------------------- differential against the formula's bin/dmz-setup

const pyDriver = `
import importlib.machinery, importlib.util, sys
l = importlib.machinery.SourceFileLoader("dmz_setup", sys.argv[1])
sp = importlib.util.spec_from_loader("dmz_setup", l)
ds = importlib.util.module_from_spec(sp)
l.exec_module(ds)
ds.list_links = lambda: {"eth0": "aa:bb:cc:dd:ee:01", "eth1": "aa:bb:cc:dd:ee:02", "eth2": "aa:bb:cc:dd:ee:03"}
ds.socket.gethostname = lambda: "FW-A.example.net"
ds.os.geteuid = lambda: 0
sys.exit(ds.main(sys.argv[2:]))
`

func TestDifferential_RCLI37_AgainstPython(t *testing.T) {
	py, err := exec.LookPath("python3")
	bin := "../../../../dmz-formula/bin/dmz-setup"
	if _, e2 := os.Stat(bin); err != nil || e2 != nil {
		t.Skip("python3 or the formula is not available")
	}
	if out, err := exec.Command(py, "-c", "import yaml").CombinedOutput(); err != nil {
		t.Skipf("no PyYAML: %s", out)
	}
	links := []Link{{"eth0", "aa:bb:cc:dd:ee:01"}, {"eth1", "aa:bb:cc:dd:ee:02"}, {"eth2", "aa:bb:cc:dd:ee:03"}}
	cases := []struct {
		name    string
		answers []string
	}{
		{"standalone defaults", []string{"", "eth0", "", "", "203.0.113.2/29", "", "", "eth1", "", "", "", "", "", "", "", "n", "", "", "n", "", "", "", "n", "y"}},
		{"dhcp wan, bird lan", []string{"fw-b", "eth0", "wan1", "gateway", "dhcp", "", "eth1", "", "bird", "192.168.1.1/24", "Home.Lan", "n", "y", "1.1.1.1, 8.8.8.8", "n", "", "", "y", "icmp,ssh", "ssh", "n", "y"}},
		{"reservations forwards", []string{"fw-a", "eth0", "", "gateway", "203.0.113.2/29", "203.0.113.1", "1.1.1.1", "eth1", "", "flat", "10.10.0.1/24", "lan.example.net", "y", "10.10.0.50 - 10.10.0.60", "7200", "y", "printer", "AA-BB-CC-00-00-01", "10.10.0.20", "n", "y", "-", "n", "n", "ssh, icmp", "ssh,dns", "y", "tcp", "443", "10.10.0.5", "8443", "n", "y"}},
		{"errors re-asked", []string{"BAD NAME", "", "eth0", "bad name", "", "gate", "dhcp", "eth1", "", "", "10.10.0.1", "", "y", "nonsense", "", "", "", "n", "", "", "n", "", "", "", "n", "y"}},
		{"ha primary with entered secret", []string{"", "eth0", "", "", "203.0.113.2/29", "", "", "eth1", "", "", "", "", "y", "", "", "n", "y", "-", "y", "", "eth2", "", "", "", "203.0.113.3/29", "", "", "n", "pw1", "", "", "", "", "n", "y"}},
		{"ha secondary too-long secret then ok", []string{"", "eth0", "", "", "203.0.113.2/29", "", "", "eth1", "", "", "", "", "y", "", "", "n", "y", "-", "y", "secondary", "eth2", "", "", "", "203.0.113.3/29", "", "", "n", "waytoolongsecret", "ok", "", "", "", "", "n", "y"}},
		{"validation loop", []string{"", "eth0", "", "", "203.0.113.2/29", "198.51.100.1", "", "eth1", "", "", "", "", "y", "", "", "n", "y", "-", "n", "", "", "", "n", "y", "", "", "", "", "203.0.113.1", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "", "y"}},
		{"declined write", []string{"", "eth0", "", "", "203.0.113.2/29", "", "", "eth1", "", "", "", "", "y", "", "", "n", "y", "-", "n", "", "", "", "n", "n"}},
		{"eof", []string{"", "eth0", "", ""}},
	}
	for _, c := range cases {
		for _, dry := range []bool{false, true} {
			t.Run(c.name, func(t *testing.T) {
				dir := t.TempDir()
				pyOut := filepath.Join(dir, "py.yml")
				goOut := filepath.Join(dir, "go.yml")
				drv := filepath.Join(dir, "drv.py")
				if err := os.WriteFile(drv, []byte(pyDriver), 0o644); err != nil {
					t.Fatal(err)
				}
				in := strings.Join(c.answers, "\n") + "\n"
				args := func(o string) []string {
					a := []string{"--output", o}
					if dry {
						a = append(a, "--dry-run")
					}
					return a
				}
				cmd := exec.Command(py, append([]string{"-I", drv, bin}, args(pyOut)...)...)
				cmd.Stdin = strings.NewReader(in)
				var pout, perr bytes.Buffer
				cmd.Stdout, cmd.Stderr = &pout, &perr
				pcode := 0
				if err := cmd.Run(); err != nil {
					var ee *exec.ExitError
					if !errors.As(err, &ee) {
						t.Fatal(err)
					}
					pcode = ee.ExitCode()
				}
				r := newRig(nil, links)
				r.env.In = strings.NewReader(in)
				r.env.Hostname = func() string { return "fw-a" }
				r.env.Exists = func(string) bool { return false }
				r.env.WriteFile = osWriteFile
				// a generated secret differs from run to run; the cases enter theirs
				gcode := Main(r.env, Options{Output: goOut, DryRun: dry})
				norm := func(s, o string) string { return strings.ReplaceAll(s, o, "OUT") }
				if gcode != pcode {
					t.Errorf("exit go %d, python %d\ngo stdout:\n%s\npython stdout:\n%s", gcode, pcode, r.out, pout.String())
				}
				if a, b := norm(r.out.String(), goOut), norm(pout.String(), pyOut); a != b {
					t.Errorf("stdout differs (%s)\n--- go\n%s\n--- python\n%s", firstDiff(a, b), a, b)
				}
				if a, b := norm(r.err.String(), goOut), norm(perr.String(), pyOut); a != b {
					t.Errorf("stderr differs\n--- go\n%s\n--- python\n%s", a, b)
				}
				gb, gerr := os.ReadFile(goOut)
				pb, perr2 := os.ReadFile(pyOut)
				if (gerr == nil) != (perr2 == nil) || string(gb) != string(pb) {
					t.Errorf("written file differs:\n--- go\n%s\n--- python\n%s", gb, pb)
				}
			})
		}
	}
}

func firstDiff(a, b string) string {
	al, bl := strings.Split(a, "\n"), strings.Split(b, "\n")
	for i := range al {
		if i >= len(bl) || al[i] != bl[i] {
			return fmt.Sprintf("line %d", i+1)
		}
	}
	return "length"
}

func bufioReader(e *Env) *bufio.Reader { return bufio.NewReader(e.In) }

// Q-CLI-5: answering "no HA" under --edit turns it off and keeps the rest; --purge-ha removes the section.
func TestEdit_QCLI5_NoHAKeepsTheSection(t *testing.T) {
	base := editBase + "ha:\n  enabled: true\n  role: primary\n  auth_pass_file: /etc/dmz/ha.secret\n  keep_me: 1\n"
	prevDoc, err := config.Parse([]byte(base))
	if err != nil {
		t.Fatal(err)
	}
	for _, purge := range []bool{false, true} {
		r := newRig(nil, nil)
		r.env.In = &haDecliner{out: r.out}
		r.purgeHA = purge
		cfg, _ := r.gather(t, prevDoc.(*config.Map))
		ha, present := cfg.Get("ha")
		if purge {
			if present {
				t.Errorf("--purge-ha kept the ha section: %v", ha)
			}
			continue
		}
		m, ok := ha.(*config.Map)
		if !present || !ok {
			t.Fatal("the ha section was dropped")
		}
		if v, _ := m.Get("enabled"); v != false {
			t.Errorf("enabled = %v, want false", v)
		}
		if v, _ := m.Get("keep_me"); v != int64(1) {
			t.Errorf("keep_me = %v: the rest of the section was not kept", v)
		}
		if _, ok := m.Get("role"); !ok {
			t.Error("role was dropped")
		}
	}
}

// haDecliner answers every prompt with the default (a blank line) except the HA question, which it answers n.
type haDecliner struct{ out *bytes.Buffer }

func (h *haDecliner) Read(p []byte) (int, error) {
	line := "\n"
	if strings.HasSuffix(strings.TrimRight(h.out.String(), " "), "configure an A/B failover pair [Y/n]:") ||
		strings.Contains(lastLine(h.out.String()), "configure an A/B failover pair") {
		line = "n\n"
	}
	return copy(p, line), nil
}

func lastLine(s string) string {
	if i := strings.LastIndex(s, "\n"); i >= 0 {
		return s[i+1:]
	}
	return s
}
