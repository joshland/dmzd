// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/host"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/pairing"
)

var clock = time.Date(2026, 10, 31, 12, 0, 0, 0, time.UTC)

// fakeRun is the runner of a node: it answers the status questions the checks ask, remembers what ran, and flips to "managed" when the takeover arms its
// timer. ssh and ssh-keyscan are answered by sshFn (the primary's export, in-process).
type fakeRun struct {
	log          []string
	stdins       []string
	managed      bool
	pending      bool
	failTakeover bool
	sshFn        func(c apply.Cmd) apply.Result
}

func (f *fakeRun) Run(_ context.Context, c apply.Cmd) apply.Result {
	s := c.String()
	f.log = append(f.log, s)
	if c.Stdin != "" {
		f.stdins = append(f.stdins, c.Stdin)
	}
	switch {
	case strings.HasPrefix(s, "ssh"):
		if f.sshFn != nil {
			return f.sshFn(c)
		}
		return apply.Result{Code: 255, Stderr: "no ssh in this test"}
	case strings.HasPrefix(s, "systemd-run"):
		if f.failTakeover {
			return apply.Result{Code: 1, Stderr: "cannot arm"}
		}
		f.managed, f.pending = true, true
		return apply.Result{}
	case s == "systemctl is-active dmz-takeover-rollback.timer":
		return state(f.pending, "active", "inactive")
	case s == "systemctl is-active NetworkManager.service":
		return state(!f.managed, "active", "inactive")
	case s == "systemctl is-enabled NetworkManager.service":
		return state(!f.managed, "enabled", "masked")
	case s == "systemctl is-active systemd-networkd.service":
		return state(f.managed, "active", "inactive")
	case strings.HasPrefix(s, "systemctl is-active "), strings.HasPrefix(s, "systemctl is-enabled "):
		return apply.Result{Stdout: "inactive\n", Code: 3}
	case s == "ss -H -lunpt sport = :53": // R-CLI-67: dnsdist holds port 53 once the apply is done
		return apply.Result{Stdout: "udp UNCONN 0 0 0.0.0.0:53 0.0.0.0:* users:((\"dnsdist\",pid=431,fd=7))\n"}
	case strings.HasPrefix(s, "ip -j addr show"):
		return apply.Result{Stdout: `[{"ifname":"enp1s0","link_type":"ether","address":"aa:bb:cc:00:00:01","operstate":"UP","addr_info":[{"family":"inet","local":"203.0.113.2","prefixlen":29}]},{"ifname":"enp2s0","link_type":"ether","address":"aa:bb:cc:00:00:02","operstate":"UP","addr_info":[]}]`}
	case strings.HasPrefix(s, "ip -j route show default"):
		return apply.Result{Stdout: `[{"dst":"default","gateway":"203.0.113.1","dev":"enp1s0","protocol":"static"}]`}
	}
	return apply.Result{}
}

func state(on bool, yes, no string) apply.Result {
	if on {
		return apply.Result{Stdout: yes + "\n"}
	}
	return apply.Result{Stdout: no + "\n", Code: 3}
}

// mutating lists the logged commands that change the machine.
func (f *fakeRun) mutating() []string {
	var out []string
	for _, l := range f.log {
		for _, p := range []string{"systemd-run", "systemctl disable", "systemctl enable", "systemctl mask", "systemctl start", "systemctl stop", "sh -c", "nft -f", "networkctl"} {
			if strings.HasPrefix(l, p) && !strings.HasPrefix(l, "sh -c command -v") {
				out = append(out, l)
			}
		}
	}
	return out
}

type node struct {
	t    *testing.T
	root string
	run  *fakeRun
	out  bytes.Buffer
	err  bytes.Buffer
	now  time.Time
	env  map[string]string // more environment (SUDO_USER)
}

func newNode(t *testing.T) *node {
	t.Helper()
	n := &node{t: t, root: t.TempDir(), run: &fakeRun{}, now: clock}
	for p, c := range map[string]string{"etc/os-release": "ID=arch\n", "etc/resolv.conf": "nameserver 9.9.9.9\n"} {
		n.put(p, c, 0o644)
	}
	return n
}

func (n *node) put(rel, content string, mode os.FileMode) {
	n.t.Helper()
	p := filepath.Join(n.root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		n.t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		n.t.Fatal(err)
	}
	_ = os.Chmod(p, mode)
}

func (n *node) read(rel string) string {
	b, err := os.ReadFile(filepath.Join(n.root, rel))
	if err != nil {
		n.t.Fatal(err)
	}
	return string(b)
}

func (n *node) mode(rel string) os.FileMode {
	fi, err := os.Stat(filepath.Join(n.root, rel))
	if err != nil {
		n.t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func (n *node) exists(rel string) bool {
	_, err := os.Stat(filepath.Join(n.root, rel))
	return err == nil
}

func (n *node) ctx(stdin string) *cli.Ctx {
	return &cli.Ctx{Prog: "dmzctl", Stdout: &n.out, Stderr: &n.err, Stdin: strings.NewReader(stdin), Env: func(k string) string {
		if k == "DMZ_ROOT" {
			return n.root
		}
		if k == host.InlineEnv {
			return "1" // R-CLI-54: the unit is not started in a test
		}
		return n.env[k]
	}, Runner: n.run, Now: func() time.Time { return n.now }, Ctx: context.Background()}
}

func root() *cli.Spec {
	return &cli.Spec{Name: "dmzctl", Flags: []*cli.Flag{{Names: []string{"-c", "--config"}, Dest: "config", Kind: cli.String, Metavar: "FILE"}}, Subs: []*cli.Spec{Spec()}}
}

// ctl runs `dmzctl bootstrap ...` and returns the exit status; the output of every run adds up in n.out and n.err.
func (n *node) ctl(stdin string, args ...string) int {
	n.out.Reset()
	n.err.Reset()
	return cli.Execute(n.ctx(stdin), root(), append([]string{"bootstrap"}, args...))
}

func readTree(t *testing.T, dir string) map[string]string {
	t.Helper()
	out := map[string]string{}
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if strings.HasPrefix(strings.TrimPrefix(p, dir), LogDir+"/") { // R-CLI-114: every run writes its own log; that is not a change of state
			return nil
		}
		b, _ := os.ReadFile(p)
		fi, _ := d.Info()
		out[strings.TrimPrefix(p, dir)] = string(b) + "|" + fi.Mode().String()
		return nil
	})
	return out
}

func sameTree(t *testing.T, a, b map[string]string) {
	t.Helper()
	for k, v := range a {
		if b[k] != v {
			t.Errorf("%s changed", k)
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			t.Errorf("%s appeared", k)
		}
	}
}

func example(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "reference", "examples", name+".yml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// secondaryYAML turns the HA example (the primary) into the other node: its own addresses, the shared ones unchanged.
func secondaryYAML(primary string) string {
	r := strings.NewReplacer("role: primary", "role: secondary", "address: 192.168.255.1/30", "address: 192.168.255.2/30", "peer: 192.168.255.2", "peer: 192.168.255.1",
		"address: 203.0.113.2/29", "address: 203.0.113.4/29", "address: 10.10.0.1/24", "address: 10.10.0.2/24", "secondary: [10.10.1.1/24]", "secondary: [10.10.1.2/24]",
		"router_id: 10.10.0.1", "router_id: 10.10.0.2", "hostname: fw-a", "hostname: fw-b", `"aa:bb:cc:dd:ee:01"`, `"aa:bb:cc:dd:ff:01"`, `"aa:bb:cc:dd:ee:02"`, `"aa:bb:cc:dd:ff:02"`,
		`"aa:bb:cc:dd:ee:03"`, `"aa:bb:cc:dd:ff:03"`, "ip: 10.10.0.20", "ip: 10.10.0.20")
	return r.Replace(primary)
}

func hostKey(t *testing.T) (line, fp string) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var blob []byte
	for _, part := range [][]byte{[]byte("ssh-ed25519"), pub} {
		l := make([]byte, 4)
		binary.BigEndian.PutUint32(l, uint32(len(part)))
		blob = append(append(blob, l...), part...)
	}
	b64 := base64.StdEncoding.EncodeToString(blob)
	fp, _ = Fingerprint(b64)
	return "ssh-ed25519 " + b64 + " root@fw-a\n", fp
}

// primary is a node with the HA example as its config, an SSH host key and tunnel keys already made by an apply.
func primaryNode(t *testing.T) *node {
	n := newNode(t)
	n.put("etc/dmz/gateway.yml", example(t, "gateway-ha-vpn"), 0o640)
	autoPair(t, n)
	line, _ := hostKey(t)
	n.put("etc/ssh/ssh_host_ed25519_key.pub", line, 0o644)
	n.put("etc/dmz/wg/wgr0/private.key", "PRIVATEKEYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n", 0o600)
	n.put("etc/dmz/wg/wgr0/public.key", "PUBLICKEYBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=\n", 0o644)
	n.put("etc/dmz/wg/branch1/private.key", "PRIVATEKEYCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC=\n", 0o600)
	n.put("etc/dmz/wg/branch1/public.key", "PUBLICKEYDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD=\n", 0o644)
	return n
}

func TestBootstrap_QCLI12_PrimaryRunsAndASecondRunChangesNothing(t *testing.T) {
	n := primaryNode(t)
	if rc := n.ctl("y\n", "--yes"); rc != 0 { // "y": the operator confirms the pairing code (the simulated peer shows one)
		t.Fatalf("first run rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	first := n.out.String()
	for _, want := range []string{"changed       secrets", "changed       takeover", "changed       pairing", "dmzpair1."} {
		if !strings.Contains(first, want) {
			t.Errorf("the first run lacks %q:\n%s", want, first)
		}
	}
	secret := strings.TrimSpace(n.read("etc/dmz/ha/vrrp.secret"))
	if len(secret) != 8 || n.mode("etc/dmz/ha/vrrp.secret") != 0o600 {
		t.Errorf("secret %q mode %o", secret, n.mode("etc/dmz/ha/vrrp.secret"))
	}
	n.run.pending = false // the operator ran `dmzctl host confirm`, which also records the confirmed takeover (R-CLI-54)
	n.put("var/lib/dmz/takeover-status.json", `{"state":"confirmed"}`, 0o644)
	before := readTree(t, n.root)
	mark := len(n.run.log)
	if rc := n.ctl("", "--yes"); rc != 0 {
		t.Fatalf("second run rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	second := n.out.String()
	if !strings.Contains(second, "nothing to do") || strings.Contains(second, "changed ") || strings.Contains(second, "would change") {
		t.Errorf("the second run must change nothing:\n%s", second)
	}
	sameTree(t, before, readTree(t, n.root))
	rest := &fakeRun{log: n.run.log[mark:]}
	if m := rest.mutating(); len(m) > 0 {
		t.Errorf("the second run ran mutating commands: %v", m)
	}
	if !strings.Contains(second, "dmzpair1.") {
		t.Errorf("an unused token is shown again:\n%s", second)
	}
}

func TestBootstrap_QCLI12_DryRunWritesAndRunsNothing(t *testing.T) {
	n := primaryNode(t)
	before := readTree(t, n.root)
	if rc := n.ctl("", "--dry-run"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	if !strings.Contains(n.out.String(), "would change  secrets") || !strings.Contains(n.out.String(), "would change  takeover") {
		t.Errorf("the plan:\n%s", n.out.String())
	}
	sameTree(t, before, readTree(t, n.root))
	if m := n.run.mutating(); len(m) > 0 {
		t.Errorf("a dry run ran %v", m)
	}
	if n.exists("etc/dmz/ha/vrrp.secret") || n.exists("var/lib/dmz/bootstrap/pairing.json") {
		t.Error("a dry run created files")
	}
}

func TestBootstrap_QCLI12_AskBeforeApplying(t *testing.T) {
	n := primaryNode(t)
	if rc := n.ctl("n\n"); rc != 1 || n.exists("etc/dmz/ha/vrrp.secret") {
		t.Errorf("answering no must change nothing: rc %d", rc)
	}
	if rc := n.ctl("y\n", "--no-takeover"); rc != 0 || !n.exists("etc/dmz/ha/vrrp.secret") {
		t.Errorf("answering yes applies: rc %d\n%s", rc, n.err.String())
	}
}

func TestBootstrap_QCLI12_MissingConfigWritesADraftAndStops(t *testing.T) {
	n := newNode(t)
	if rc := n.ctl("", "--yes"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, n.err.String())
	}
	// R-CLI-101: the draft is the two files of the split layout
	if !n.exists("etc/dmz/node.yml") || !n.exists("etc/dmz/dmzd.yml") || n.exists("etc/dmz/gateway.yml") ||
		!strings.Contains(n.out.String(), "Review") || strings.Contains(n.out.String(), "takeover") {
		t.Errorf("a missing config gets a draft (node.yml and dmzd.yml) and the run stops for review:\n%s", n.out.String())
	}
	node, shared := n.read("etc/dmz/node.yml"), n.read("etc/dmz/dmzd.yml")
	n.out.Reset()
	n.ctl("", "--yes", "--no-takeover")
	if n.read("etc/dmz/node.yml") != node || n.read("etc/dmz/dmzd.yml") != shared {
		t.Error("an existing configuration is never overwritten")
	}
}

func TestBootstrap_QCLI12_ResumesAfterAFailedTakeover(t *testing.T) {
	n := primaryNode(t)
	n.run.failTakeover = true
	if rc := n.ctl("", "--yes"); rc != 1 || !strings.Contains(n.out.String(), "refused") || !strings.Contains(n.out.String(), "continues where it stopped") {
		t.Fatalf("rc %d\n%s", rc, n.out.String())
	}
	secret := n.read("etc/dmz/ha/vrrp.secret")
	if n.exists("var/lib/dmz/bootstrap/pairing.json") {
		t.Error("the token is issued after the takeover, not before")
	}
	n.run.failTakeover = false
	if rc := n.ctl("y\n", "--yes"); rc != 0 {
		t.Fatalf("the rerun must continue: rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	if n.read("etc/dmz/ha/vrrp.secret") != secret {
		t.Error("the rerun replaced the secret")
	}
	if !n.exists("var/lib/dmz/bootstrap/pairing.json") {
		t.Error("the rerun issued no token")
	}
}

func TestBootstrap_QCLI12_NeverOverwritesAndRotatesOnRequestWithABackup(t *testing.T) {
	n := primaryNode(t)
	n.put("etc/dmz/ha/vrrp.secret", "mine\n", 0o600)
	if rc := n.ctl("", "--yes", "--no-takeover"); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, n.err.String())
	}
	if n.read("etc/dmz/ha/vrrp.secret") != "mine\n" {
		t.Error("an existing secret was replaced")
	}
	if rc := n.ctl("", "--yes", "--no-takeover", "--rotate-ha-secret"); rc != 0 {
		t.Fatalf("rotate rc %d\n%s", rc, n.err.String())
	}
	if now := n.read("etc/dmz/ha/vrrp.secret"); now == "mine\n" || len(strings.TrimSpace(now)) != 8 {
		t.Errorf("rotated secret %q", now)
	}
	var found bool
	entries, _ := os.ReadDir(filepath.Join(n.root, "var/lib/dmz/backup"))
	for _, e := range entries {
		if b, _ := os.ReadFile(filepath.Join(n.root, "var/lib/dmz/backup", e.Name())); string(b) == "mine\n" {
			found = true
			if fi, _ := e.Info(); fi.Mode().Perm() != 0o600 {
				t.Errorf("backup mode %o", fi.Mode().Perm())
			}
		}
	}
	if !found || n.mode("var/lib/dmz/backup") != 0o700 {
		t.Errorf("the old secret must be backed up in a 0700 directory (found %v, mode %o)", found, n.mode("var/lib/dmz/backup"))
	}
}

func TestBootstrap_QCLI12_RefusesUnsafeOrContradictoryStates(t *testing.T) {
	tests := []struct {
		name  string
		setup func(n *node)
		args  []string
		want  string
	}{
		{"secret readable by others", func(n *node) { n.put("etc/dmz/ha/vrrp.secret", "abc\n", 0o644) }, nil, "must be 0600"},
		{"secret too long", func(n *node) { n.put("etc/dmz/ha/vrrp.secret", "123456789\n", 0o600) }, nil, "1 to 8 characters"},
		{"role does not match the config", func(n *node) {}, []string{"--role", "secondary"}, "the configuration says this node is primary"},
		{"--join on a primary", func(n *node) {}, []string{"--join", "x.y.z"}, "--join is for the secondary"},
		{"rotate on a standalone box", func(n *node) { n.put("etc/dmz/gateway.yml", example(t, "gateway-standalone"), 0o640) }, []string{"--rotate-ha-secret"}, "no HA"},
		{"invalid config", func(n *node) { n.put("etc/dmz/gateway.yml", "hostname: x\nlan: nope\n", 0o640) }, nil, "is invalid"},
		{"peer is this node", func(n *node) {
			n.put("etc/dmz/gateway.yml", strings.Replace(example(t, "gateway-ha-vpn"), "peer: 192.168.255.2", "peer: 192.168.255.1", 1), 0o640)
		}, nil, ""},
		{"not a supported family", func(n *node) { n.put("etc/os-release", "ID=ubuntu\nID_LIKE=debian\n", 0o644) }, nil, "Arch Linux, Fedora and Debian only"},
		{"no ssh host key", func(n *node) { _ = os.Remove(filepath.Join(n.root, "etc/ssh/ssh_host_ed25519_key.pub")) }, []string{"--no-takeover"}, "ssh-keygen -A"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			n := primaryNode(t)
			tc.setup(n)
			before := n.read("etc/dmz/gateway.yml")
			rc := n.ctl("", append([]string{"--yes"}, tc.args...)...)
			if rc != 1 {
				t.Fatalf("rc %d, want a refusal\n%s", rc, n.out.String())
			}
			if tc.want != "" && !strings.Contains(n.out.String(), tc.want) {
				t.Errorf("want %q in:\n%s", tc.want, n.out.String())
			}
			if n.read("etc/dmz/gateway.yml") != before {
				t.Error("a refusal changed the config")
			}
			if m := n.run.mutating(); len(m) > 0 {
				t.Errorf("a refusal ran %v", m)
			}
		})
	}
}

func TestBootstrap_QCLI12_LockRefusesASecondRun(t *testing.T) {
	n := primaryNode(t)
	lp := filepath.Join(n.root, lockPath)
	if err := os.MkdirAll(filepath.Dir(lp), 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.OpenFile(lp, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	if rc := n.ctl("", "--yes"); rc != 1 || !strings.Contains(n.err.String(), "another dmzctl bootstrap is running") {
		t.Errorf("rc %d: %s", rc, n.err.String())
	}
	if n.exists("etc/dmz/ha/vrrp.secret") {
		t.Error("a locked run wrote a secret")
	}
}

func TestBootstrap_QCLI13_TokenShapeVersionChecksumAndExpiry(t *testing.T) {
	tok := Token{Addr: "192.168.255.1", FP: "SHA256:abc", Expiry: clock.Add(time.Hour).Unix(), Nonce: "n", Vrid: 10, VIP: "10.10.0.254/24"}
	good := tok.Encode()
	if got, err := ParseToken(good, clock); err != nil || got != tok {
		t.Fatalf("round trip: %v %+v", err, got)
	}
	parts := strings.Split(good, ".")
	flip := func(s string) string {
		b := []byte(s)
		if b[3] == 'A' {
			b[3] = 'B'
		} else {
			b[3] = 'A'
		}
		return string(b)
	}
	tests := []struct {
		name, token, want string
		now               time.Time
	}{
		{"altered payload", parts[0] + "." + flip(parts[1]) + "." + parts[2], "altered", clock},
		{"cut short", good[:len(good)-2], "altered", clock},
		{"wrong version", "dmzpair9." + parts[1] + "." + parts[2], "version", clock},
		{"not a token", "hello", "malformed", clock},
		{"expired", good, "expired", clock.Add(2 * time.Hour)},
		{"just expired", good, "expired", time.Unix(tok.Expiry, 0)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ParseToken(tc.token, tc.now); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("want an error with %q, got %v", tc.want, err)
			}
		})
	}
}

// pair makes a primary that has issued a token, a secondary whose ssh reaches the primary's export in-process, and returns them with the token.
func pair(t *testing.T) (p, s *node, token string, hostFP string) {
	t.Helper()
	p = primaryNode(t)
	line, fp := hostKey(t)
	p.put("etc/ssh/ssh_host_ed25519_key.pub", line, 0o644)
	if rc := p.ctl("", "--yes", "--no-takeover"); rc != 0 {
		t.Fatalf("primary rc %d\n%s\n%s", rc, p.out.String(), p.err.String())
	}
	rec := p.read("var/lib/dmz/bootstrap/pairing.json")
	token = rec[strings.Index(rec, "dmzpair1."):]
	token = token[:strings.Index(token, `"`)]
	s = newNode(t)
	s.put("etc/dmz/gateway.yml", secondaryYAML(example(t, "gateway-ha-vpn")), 0o640)
	autoPair(t, s)
	scanLine := strings.TrimPrefix(line, "")
	s.run.sshFn = func(c apply.Cmd) apply.Result {
		if c.Argv[0] == "ssh-keyscan" {
			return apply.Result{Stdout: "192.168.255.1 " + strings.TrimSpace(scanLine[:strings.LastIndex(scanLine, " ")]) + "\n"}
		}
		mode := c.Argv[len(c.Argv)-1][strings.LastIndex(c.Argv[len(c.Argv)-1], " ")+1:]
		var out, errb bytes.Buffer
		pc := p.ctx(c.Stdin)
		pc.Stdout, pc.Stderr = &out, &errb
		if rc := cli.Execute(pc, root(), []string{"bootstrap", "--export-pairing", mode}); rc != 0 {
			return apply.Result{Code: rc, Stderr: errb.String()}
		}
		return apply.Result{Stdout: out.String()}
	}
	return p, s, token, fp
}

func TestBootstrap_QCLI13_JoinPullsSecretAndKeysAndVerifiesThem(t *testing.T) {
	p, s, token, _ := pair(t)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 {
		t.Fatalf("join rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	out := s.out.String()
	for _, want := range []string{"changed       secrets", "sha256 compared", "the HA link answers"} {
		if !strings.Contains(out, want) {
			t.Errorf("the join lacks %q:\n%s", want, out)
		}
	}
	for _, f := range []string{"etc/dmz/ha/vrrp.secret", "etc/dmz/wg/wgr0/private.key", "etc/dmz/wg/wgr0/public.key"} {
		if strings.TrimSpace(s.read(f)) != strings.TrimSpace(p.read(f)) {
			t.Errorf("%s differs from the primary's", f)
		}
	}
	if s.mode("etc/dmz/ha/vrrp.secret") != 0o600 || s.mode("etc/dmz/wg/wgr0/private.key") != 0o600 || s.mode("etc/dmz/wg/wgr0/public.key") != 0o644 || s.mode("etc/dmz/wg") != 0o700 || s.mode("etc/dmz/wg/wgr0") != 0o700 {
		t.Error("modes: secret 0600, private key 0600, public key 0644, key directories 0700")
	}
	// the token is spent once the secondary confirmed
	if rec := p.read("var/lib/dmz/bootstrap/pairing.json"); !strings.Contains(rec, `"used":`) || strings.Contains(rec, `"used":0`) {
		t.Errorf("the primary was not told: %s", rec)
	}
	// a second join run changes nothing and does not contact the primary
	before := readTree(t, s.root)
	mark := len(s.run.log)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 {
		t.Fatalf("second join rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	if !strings.Contains(s.out.String(), "nothing to do") {
		t.Errorf("the second join:\n%s", s.out.String())
	}
	sameTree(t, before, readTree(t, s.root))
	for _, l := range s.run.log[mark:] {
		if strings.HasPrefix(l, "ssh") {
			t.Errorf("the second join contacted the primary: %s", l)
		}
	}
}

func TestBootstrap_QCLI13_NothingSecretIsPrinted(t *testing.T) {
	p, s, token, _ := pair(t)
	var all strings.Builder
	all.WriteString(p.out.String() + p.err.String())
	s.ctl("", "--yes", "--no-takeover", "--join", token)
	all.WriteString(s.out.String() + s.err.String() + strings.Join(s.run.log, "\n") + strings.Join(p.run.log, "\n") + strings.Join(s.run.stdins, "\n") + token)
	secrets := []string{strings.TrimSpace(p.read("etc/dmz/ha/vrrp.secret")), strings.TrimSpace(p.read("etc/dmz/wg/wgr0/private.key"))}
	for _, sec := range secrets {
		if strings.Contains(all.String(), sec) {
			t.Errorf("a secret appeared in the output, a command line or the token")
		}
	}
	dec, _ := base64.RawURLEncoding.DecodeString(strings.Split(token, ".")[1])
	if strings.Contains(string(dec), secrets[0]) {
		t.Error("the token carries the secret")
	}
	if strings.Contains(p.out.String()+s.out.String(), "PRIVATEKEY") {
		t.Error("key material in the output")
	}
}

func TestBootstrap_QCLI13_HostKeyMismatchIsARefusalAndNothingIsSent(t *testing.T) {
	_, s, token, _ := pair(t)
	other, _ := hostKey(t)
	s.run.sshFn = func(c apply.Cmd) apply.Result {
		if c.Argv[0] == "ssh-keyscan" {
			return apply.Result{Stdout: "192.168.255.1 " + strings.TrimSpace(other[:strings.LastIndex(other, " ")]) + "\n"}
		}
		t.Errorf("ssh was run although the host key did not match: %v", c.Argv)
		return apply.Result{Code: 1}
	}
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 1 || !strings.Contains(s.out.String(), "refusing") {
		t.Fatalf("rc %d\n%s", rc, s.out.String())
	}
	if s.exists("etc/dmz/ha/vrrp.secret") {
		t.Error("a mismatch wrote the secret")
	}
	for _, l := range s.run.log {
		if strings.HasPrefix(l, "ssh ") {
			t.Errorf("a connection was attempted: %s", l)
		}
	}
}

// The join's session is pinned to the token's host key and runs the export under sudo; the nonce goes on stdin, never on a command line. The ssh options
// of the session are hassh's (TestOpenPinned_Report116_PinsTheKeyAndNeverTrustsOnFirstUse).
func TestBootstrap_QCLI13_SshIsPinnedAndNeverAsks(t *testing.T) {
	_, s, token, fp := pair(t)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, s.err.String())
	}
	var ssh string
	for _, l := range s.run.log {
		if strings.HasPrefix(l, "ssh ") {
			ssh = l
			break
		}
	}
	got, err := Fingerprint(strings.Fields(dialed.key)[1])
	if err != nil || got != fp || dialed.dest != "192.168.255.1" {
		t.Errorf("the session was not pinned to the token's key: %+v (%s, want %s)", dialed, got, fp)
	}
	if !strings.Contains(ssh, "sudo dmzctl bootstrap --export-pairing bundle") {
		t.Errorf("the export does not run under sudo: %s", ssh)
	}
	if strings.Contains(ssh, token) || strings.Contains(ssh, strings.Split(token, ".")[1]) {
		t.Error("the token is on the ssh command line (the nonce goes on stdin)")
	}
	entries, _ := os.ReadDir(filepath.Join(s.root, "var/lib/dmz/bootstrap"))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "known_hosts") {
			t.Errorf("the temporary known_hosts file %s was left behind", e.Name())
		}
	}
}

func TestBootstrap_QCLI13_JoinRefusals(t *testing.T) {
	tests := []struct {
		name  string
		setup func(p, s *node)
		args  func(token string) []string
		now   time.Duration
		want  string
	}{
		{"expired token", func(p, s *node) {}, nil, 2 * time.Hour, "expired"},
		{"tampered token", func(p, s *node) {}, func(tk string) []string { return []string{"--join", tk[:len(tk)-3] + "xxx"} }, 0, "altered"},
		{"token from another peer", func(p, s *node) {
			s.put("etc/dmz/gateway.yml", strings.Replace(s.read("etc/dmz/gateway.yml"), "peer: 192.168.255.1", "peer: 192.168.255.3", 1), 0o640)
		}, nil, 0, "ha.peer"},
		{"vrid differs", func(p, s *node) {
			s.put("etc/dmz/gateway.yml", strings.Replace(s.read("etc/dmz/gateway.yml"), "vrid: 10", "vrid: 11", 1), 0o640)
		}, nil, 0, "vrid"},
		{"vip differs", func(p, s *node) {
			s.put("etc/dmz/gateway.yml", strings.Replace(s.read("etc/dmz/gateway.yml"), "lan: 10.10.0.254/24", "lan: 10.10.0.253/24", 1), 0o640)
		}, nil, 0, "vip.lan"},
		{"both nodes primary", func(p, s *node) {
			s.put("etc/dmz/gateway.yml", strings.Replace(s.read("etc/dmz/gateway.yml"), "  role: secondary\n", "  role: primary\n", 1), 0o640)
		}, nil, 0, "--join is for the secondary"},
		{"a different key is already here", func(p, s *node) {
			s.put("etc/dmz/wg/wgr0/private.key", "ANOTHERKEY\n", 0o600)
			s.put("etc/dmz/wg/wgr0/public.key", "ANOTHERPUB\n", 0o644)
		}, nil, 0, "--replace-keys"},
		{"a different secret is already here", func(p, s *node) { s.put("etc/dmz/ha/vrrp.secret", "other\n", 0o600) }, nil, 0, "--rotate-ha-secret"},
		{"the primary has no keys yet", func(p, s *node) {
			_ = os.Remove(filepath.Join(p.root, "etc/dmz/wg/wgr0/private.key"))
		}, nil, 0, "no key yet"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p, s, token, _ := pair(t)
			tc.setup(p, s)
			s.now = clock.Add(tc.now)
			args := []string{"--yes", "--no-takeover", "--join", token}
			if tc.args != nil {
				args = append([]string{"--yes", "--no-takeover"}, tc.args(token)...)
			}
			before := map[string]string{}
			for _, f := range []string{"etc/dmz/ha/vrrp.secret", "etc/dmz/wg/wgr0/private.key"} {
				if s.exists(f) {
					before[f] = s.read(f)
				}
			}
			if rc := s.ctl("", args...); rc != 1 || !strings.Contains(s.out.String(), tc.want) {
				t.Fatalf("rc %d, want a refusal with %q:\n%s", rc, tc.want, s.out.String())
			}
			for f, v := range before {
				if s.read(f) != v {
					t.Errorf("%s was changed by a refused join", f)
				}
			}
		})
	}
}

func TestBootstrap_QCLI13_JoinReplacesOnlyWhenAllowedAndBacksUp(t *testing.T) {
	p, s, token, _ := pair(t)
	s.put("etc/dmz/wg/wgr0/private.key", "ANOTHERKEY\n", 0o600)
	s.put("etc/dmz/wg/wgr0/public.key", "ANOTHERPUB\n", 0o644)
	s.put("etc/dmz/ha/vrrp.secret", "other\n", 0o600)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token, "--replace-keys", "--rotate-ha-secret"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	if strings.TrimSpace(s.read("etc/dmz/wg/wgr0/private.key")) != strings.TrimSpace(p.read("etc/dmz/wg/wgr0/private.key")) {
		t.Error("the key was not replaced")
	}
	old := 0
	entries, _ := os.ReadDir(filepath.Join(s.root, "var/lib/dmz/backup"))
	for _, e := range entries {
		if b, _ := os.ReadFile(filepath.Join(s.root, "var/lib/dmz/backup", e.Name())); strings.Contains(string(b), "ANOTHER") || string(b) == "other\n" {
			old++
		}
	}
	if old != 3 {
		t.Errorf("%d of the 3 replaced files were backed up", old)
	}
}

func TestBootstrap_QCLI13_ExportRefusesWithoutAValidToken(t *testing.T) {
	p, _, token, _ := pair(t)
	nonce := func() string {
		tk, _ := ParseToken(token, clock)
		return tk.Nonce
	}
	tests := []struct {
		name, stdin string
		now         time.Duration
	}{
		{"no nonce", "", 0}, {"wrong nonce", "AAAAAAAAAAAAAAAAAAAAAA\n", 0}, {"expired", nonce() + "\n", 2 * time.Hour},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p.now = clock.Add(tc.now)
			var out bytes.Buffer
			pc := p.ctx(tc.stdin)
			pc.Stdout = &out
			if rc := cli.Execute(pc, root(), []string{"bootstrap", "--export-pairing", "bundle"}); rc == 0 || out.Len() != 0 {
				t.Errorf("rc %d with %d bytes of output: a refused export gives nothing", rc, out.Len())
			}
		})
	}
	p.now = clock
	var out bytes.Buffer
	pc := p.ctx(nonce() + "\n")
	pc.Stdout = &out
	if rc := cli.Execute(pc, root(), []string{"bootstrap", "--export-pairing", "done"}); rc != 0 {
		t.Fatalf("done rc %d", rc)
	}
	pc = p.ctx(nonce() + "\n")
	pc.Stdout = &out
	if rc := cli.Execute(pc, root(), []string{"bootstrap", "--export-pairing", "bundle"}); rc == 0 {
		t.Error("a spent token still exports")
	}
}

func TestBootstrap_QCLI13_NewTokenAfterUseAndAfterRotation(t *testing.T) {
	p, s, token, _ := pair(t)
	s.ctl("", "--yes", "--no-takeover", "--join", token)
	if rc := p.ctl("", "--yes", "--no-takeover"); rc != 0 || !strings.Contains(p.out.String(), "a secondary paired at") {
		t.Fatalf("rc %d\n%s", rc, p.out.String())
	}
	if rc := p.ctl("", "--yes", "--no-takeover", "--new-token"); rc != 0 || !strings.Contains(p.out.String(), "changed       pairing") || !strings.Contains(p.out.String(), "dmzpair1.") {
		t.Fatalf("--new-token rc %d\n%s", rc, p.out.String())
	}
	old := p.read("var/lib/dmz/bootstrap/pairing.json")
	p.ctl("", "--yes", "--no-takeover", "--rotate-ha-secret")
	if p.read("var/lib/dmz/bootstrap/pairing.json") == old {
		t.Error("rotating the HA secret must invalidate the old token")
	}
	if p.mode("var/lib/dmz/bootstrap/pairing.json") != 0o600 || p.mode("var/lib/dmz/bootstrap") != 0o700 {
		t.Error("the pairing record must be 0600 in a 0700 directory")
	}
}

func TestBootstrap_QCLI12_JoinResumesAfterAFailureMidWay(t *testing.T) {
	_, s, token, _ := pair(t)
	inner := s.run.sshFn
	fail := true
	s.run.sshFn = func(c apply.Cmd) apply.Result {
		if fail && strings.HasSuffix(c.Argv[len(c.Argv)-1], "hashes") {
			return apply.Result{Code: 255, Stderr: "connection reset"}
		}
		return inner(c)
	}
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 1 || !strings.Contains(s.out.String(), "written, but") {
		t.Fatalf("rc %d\n%s", rc, s.out.String())
	}
	if !s.exists("etc/dmz/ha/vrrp.secret") || s.exists("var/lib/dmz/bootstrap/joined.json") {
		t.Error("the files are in place but the join is not recorded as done")
	}
	fail = false
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 || !strings.Contains(s.out.String(), "identical") {
		t.Fatalf("the rerun must finish: rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	if !s.exists("var/lib/dmz/bootstrap/joined.json") {
		t.Error("the finished join is recorded")
	}
}

func TestBootstrap_QCLI13_JoinDryRunContactsNobodyAndWritesNothing(t *testing.T) {
	_, s, token, _ := pair(t)
	before := readTree(t, s.root)
	if rc := s.ctl("", "--dry-run", "--no-takeover", "--join", token); rc != 0 || !strings.Contains(s.out.String(), "would change  secrets") {
		t.Fatalf("rc %d\n%s", rc, s.out.String())
	}
	sameTree(t, before, readTree(t, s.root))
	for _, l := range s.run.log {
		if strings.HasPrefix(l, "ssh") {
			t.Errorf("a dry run contacted the primary: %s", l)
		}
	}
}

func TestBootstrap_QCLI13_SecondaryWithoutTokenNeedsASecretOrSaysHow(t *testing.T) {
	n := newNode(t)
	n.put("etc/dmz/gateway.yml", secondaryYAML(example(t, "gateway-ha-vpn")), 0o640)
	if rc := n.ctl("", "--yes", "--no-takeover"); rc != 1 || !strings.Contains(n.out.String(), "dmzctl bootstrap --join TOKEN") {
		t.Fatalf("rc %d\n%s", rc, n.out.String())
	}
	n.put("etc/dmz/ha/vrrp.secret", "copied\n", 0o600)
	if rc := n.ctl("", "--yes", "--no-takeover"); rc != 0 || !strings.Contains(n.out.String(), "not compared with the primary") {
		t.Fatalf("a secret copied by hand is accepted, with a note: rc %d\n%s", rc, n.out.String())
	}
}

func TestBootstrap_QCLI13_PrimaryAddressOverrideKeepsThePin(t *testing.T) {
	_, s, token, _ := pair(t)
	inner := s.run.sshFn
	s.run.sshFn = func(c apply.Cmd) apply.Result {
		if c.Argv[0] == "ssh-keyscan" && c.Argv[len(c.Argv)-1] != "10.0.0.5" {
			t.Errorf("scanned %v, want the --primary address", c.Argv)
		}
		if c.Argv[0] == "ssh-keyscan" {
			r := inner(apply.Cmd{Argv: []string{"ssh-keyscan", "x", "192.168.255.1"}})
			r.Stdout = strings.Replace(r.Stdout, "192.168.255.1", "10.0.0.5", 1)
			return r
		}
		return inner(c)
	}
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token, "--primary", "10.0.0.5"); rc != 0 {
		t.Fatalf("rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	var ssh string
	for _, l := range s.run.log {
		if strings.HasPrefix(l, "ssh ") {
			ssh = l
		}
	}
	if !strings.Contains(ssh, "@10.0.0.5") || dialed.dest != "10.0.0.5" || !strings.HasPrefix(dialed.key, "ssh-ed25519 ") {
		t.Errorf("ssh: %s, dialed %+v", ssh, dialed)
	}
}

// Q-HA-9: --join refuses a token whose machine-id hash equals this machine's (a cloned image), before anything is pulled or written.
func TestBootstrap_QHA9_JoinRefusesSameMachineID(t *testing.T) {
	_, s, token, _ := pair(t)
	tk, err := ParseToken(token, clock)
	if err != nil {
		t.Fatal(err)
	}
	tk.MID = pairing.MachineIDHash("0123456789abcdef0123456789abcdef", pairing.Salt(tk.Vrid))
	s.put("etc/machine-id", "0123456789abcdef0123456789abcdef\n", 0o444)
	s.now = clock
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", tk.Encode()); rc != 1 || !strings.Contains(s.out.String(), "same machine-id") {
		t.Fatalf("rc %d, want a refusal naming the machine-id:\n%s", rc, s.out.String())
	}
	if s.exists("etc/dmz/ha/vrrp.secret") {
		t.Error("a refused join wrote the HA secret")
	}
}

// R-CLI-53: `dmzctl bootstrap rollback` undoes a waiting takeover at once, without waiting for the dead-man timer, and keeps what bootstrap made (the config,
// the secrets), so a second `dmzctl bootstrap` resumes. With nothing waiting it says so and changes nothing.
func TestBootstrapRollback_RCLI53_UndoesTheWaitingTakeoverNow(t *testing.T) {
	n := primaryNode(t)
	if rc := n.ctl("y\n", "--yes"); rc != 0 {
		t.Fatalf("bootstrap: rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	if !n.run.pending {
		t.Fatal("the takeover waits for its confirm")
	}
	cfg := n.read("etc/dmz/gateway.yml")
	n.run.log = nil
	if rc := n.ctl("", "rollback"); rc != 0 {
		t.Fatalf("rollback: rc %d\n%s\n%s", rc, n.out.String(), n.err.String())
	}
	log := strings.Join(n.run.log, "\n")
	if i, j := strings.Index(log, "sh /usr/lib/dmz/takeover-rollback.sh"), strings.Index(log, "systemctl stop dmz-takeover-rollback.timer"); i < 0 || j < i {
		t.Errorf("the rollback script runs now, then the timer is cancelled:\n%s", log)
	}
	if n.read("etc/dmz/gateway.yml") != cfg {
		t.Error("the config bootstrap wrote is kept")
	}
	if !strings.Contains(n.out.String(), "dmzctl bootstrap") {
		t.Errorf("says how to go on:\n%s", n.out.String())
	}

	m := newNode(t)
	if rc := m.ctl("", "rollback"); rc != 0 || !strings.Contains(m.out.String(), "nothing to roll back") {
		t.Errorf("nothing waiting: rc %d\n%s%s", rc, m.out.String(), m.err.String())
	}
}

// report-116 (owner, 2026-12-08: "By defult, root cannot login."): the join logs in as --ssh-user, else the account that ran sudo, else root.
func TestBootstrap_Report116_JoinLogsInAsTheAdmin(t *testing.T) {
	for _, tc := range []struct{ flag, sudoUser, want string }{
		{"", "joshua", "joshua"},
		{"admin", "joshua", "admin"},
		{"", "root", "root"},
		{"", "", "root"},
	} {
		_, s, token, _ := pair(t)
		args := []string{"--yes", "--no-takeover", "--join", token}
		if tc.flag != "" {
			args = append(args, "--ssh-user", tc.flag)
		}
		s.env = map[string]string{"SUDO_USER": tc.sudoUser}
		if rc := s.ctl("", args...); rc != 0 {
			t.Fatalf("%+v: rc %d\n%s\n%s", tc, rc, s.out.String(), s.err.String())
		}
		if dialed.login != tc.want || !strings.Contains(s.out.String(), "logging in to the primary as "+tc.want+"@192.168.255.1") {
			t.Errorf("%+v: logged in as %q\n%s", tc, dialed.login, s.out.String())
		}
	}
}

// R-CLI-114: every bootstrap run but a dry run leaves a log of what it printed, with its options and exit status, and never the pairing token.
func TestBootstrap_RCLI114_RunLogKeepsTheOutputNotTheToken(t *testing.T) {
	logs := func(n *node) []string {
		ms, _ := filepath.Glob(filepath.Join(n.root, LogDir, "bootstrap-*.log"))
		var out []string
		for _, m := range ms {
			if fi, err := os.Stat(m); err != nil || fi.Mode().Perm() != 0o600 {
				t.Errorf("%s: mode %v, want 0600", m, fi.Mode().Perm())
			}
			b, _ := os.ReadFile(m)
			out = append(out, string(b))
		}
		return out
	}
	p, s, token, _ := pair(t)
	primary := strings.Join(logs(p), "\n")
	if primary == "" || !strings.Contains(primary, "dmzpair1.<redacted>") || strings.Contains(primary, token) || !strings.Contains(primary, "# exit 0") {
		t.Errorf("the primary's log must show that a token was issued, without it, and the exit status:\n%s", primary)
	}
	s.now = s.now.Add(time.Minute) // a second run in another second gets its own file
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", token); rc != 0 {
		t.Fatalf("join rc %d\n%s\n%s", rc, s.out.String(), s.err.String())
	}
	s.now = s.now.Add(time.Minute)
	if rc := s.ctl("", "--yes", "--no-takeover", "--join", "dmzpair1.garbage"); rc == 0 {
		t.Fatal("a bad token must fail")
	}
	all := logs(s)
	if len(all) != 2 {
		t.Fatalf("want one log per run, got %d", len(all))
	}
	join, bad := all[0], all[1]
	for _, want := range []string{"# dmzctl bootstrap ", "--join dmzpair1.<redacted> --no-takeover --yes", "# dmzd ", "logging in to the primary as", "# exit 0"} {
		if !strings.Contains(join, want) {
			t.Errorf("the join's log lacks %q:\n%s", want, join)
		}
	}
	if strings.Contains(join, token) || !strings.Contains(bad, "# exit 1") || strings.Contains(bad, "garbage") {
		t.Errorf("the token leaked, or the failed run has no exit status:\n%s\n---\n%s", join, bad)
	}
	// a dry run writes nothing, not even its log
	s.now = s.now.Add(time.Minute)
	s.ctl("", "--dry-run", "--join", token)
	if n := len(logs(s)); n != 2 {
		t.Errorf("a dry run wrote a log (%d logs)", n)
	}
}
