// SPDX-License-Identifier: GPL-2.0-only

package vpn

import (
	"bufio"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/enrol"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// dirStore is the request directory of R-ENR-7: `<name>.req.json` files, directory 0700, files 0600, written atomically.
type dirStore struct{ dir string }

const reqSuffix = ".req.json"

func newStore(c *cli.Ctx) enrol.Store { return dirStore{c.RP(paths.RequestsDir)} }

func (s dirStore) path(name string) string { return filepath.Join(s.dir, name+reqSuffix) }
func (s dirStore) Read(name string) ([]byte, error) {
	return os.ReadFile(s.path(name))
}
func (s dirStore) Names() ([]string, error) {
	es, err := os.ReadDir(s.dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range es {
		if n := e.Name(); strings.HasSuffix(n, reqSuffix) {
			out = append(out, strings.TrimSuffix(n, reqSuffix))
		}
	}
	sort.Strings(out)
	return out, nil
}
func (s dirStore) Write(name string, data []byte) error {
	if err := os.MkdirAll(s.dir, 0o700); err != nil {
		return err
	}
	return atomicWrite(s.path(name), string(data), 0o600)
}
func (s dirStore) Remove(name string) error {
	if err := os.Remove(s.path(name)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// wgKeyGen is enrol.KeyGen through the Runner (`wg genkey`, `wg pubkey`, `wg genpsk`).
type wgKeyGen struct{ c *cli.Ctx }

func (k wgKeyGen) out(cmd apply.Cmd) (string, error) {
	r := k.c.ExecRaw(0, cmd)
	if r.Err != nil {
		return "", r.Err
	}
	return strings.TrimSpace(r.Stdout), nil
}
func (k wgKeyGen) GenKey() (string, error) { return k.out(apply.Cmd{Argv: []string{"wg", "genkey"}}) }
func (k wgKeyGen) PubKey(priv string) (string, error) {
	return k.out(apply.Cmd{Argv: []string{"wg", "pubkey"}, Stdin: priv + "\n"})
}
func (k wgKeyGen) GenPSK() (string, error) { return k.out(apply.Cmd{Argv: []string{"wg", "genpsk"}}) }

var _ enrol.KeyGen = wgKeyGen{}

// isTerminal tells a TTY stdin (the confirmation of approve asks only there); tests replace it.
var isTerminal = func(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&fs.ModeCharDevice != 0
}

func confirm(c *cli.Ctx, msg string) bool {
	if !isTerminal(c.Stdin) {
		return false
	}
	c.Printf("%s [y/N] ", msg)
	line, _ := bufio.NewReader(c.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(line)) {
	case "y", "yes":
		return true
	}
	return false
}

func fp(key string) string {
	f, _ := enrol.Fingerprint(key)
	return f
}

// storeNew is what import and add do after the request exists (R-ENR-7, R-CLI-30).
func storeNew(c *cli.Ctx, a *cli.Args, r enrol.Request) int {
	m, err := loadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	r, warn, err := enrol.StoreRequest(newStore(c), m, r, c.Now().Unix())
	if warn != "" {
		fmt.Fprintln(c.Stderr, warn)
	}
	if err != nil {
		return c.Fail(err)
	}
	c.Printf("stored request '%s'  fingerprint %s\n", r.Name, fp(r.PublicKey))
	c.Printf("compare the fingerprint with the client, then: dmzctl vpn request approve %s\n", r.Name)
	return 0
}

// R-CLI-30 `vpn request import`.
func runReqImport(c *cli.Ctx, a *cli.Args) int {
	var text string
	if a.Str("file") == "-" {
		b, _ := io.ReadAll(c.Stdin)
		text = string(b)
	} else {
		b, err := os.ReadFile(a.Str("file"))
		if err != nil {
			return c.Failf("cannot read %s: %s", a.Str("file"), errno(err))
		}
		text = string(b)
	}
	r, err := enrol.DecodeRequest(text)
	if err != nil {
		return c.Failf("bad request: %v", err)
	}
	return storeNew(c, a, r)
}

// R-CLI-30 `vpn request add`.
func runReqAdd(c *cli.Ctx, a *cli.Args) int {
	r, err := enrol.NewRequest(a.Str("name"), a.Str("pubkey"), a.Str("tunnel"), a.Str("comment"), c.Now().Unix())
	if err != nil {
		return c.Fail(err)
	}
	return storeNew(c, a, r)
}

// R-CLI-30 `vpn request list`.
func runReqList(c *cli.Ctx, a *cli.Args) int {
	now := c.Now().Unix()
	reqs, err := enrol.ListRequests(newStore(c), now, true)
	if err != nil {
		return c.Fail(err)
	}
	if len(reqs) == 0 {
		c.Println("no pending requests")
		return 0
	}
	rows := [][]string{{"NAME", "TUNNEL", "FINGERPRINT", "RECEIVED", "EXPIRES IN"}}
	for _, r := range reqs {
		t := r.Tunnel
		if t == "" {
			t = "-"
		}
		rows = append(rows, []string{r.Name, t, fp(r.PublicKey), cli.HumanAge(now-r.Created) + " ago", cli.HumanAge(enrol.RequestTTL - (now - r.Created))})
	}
	c.Printf("%s", cli.Table(rows))
	return 0
}

// R-CLI-30 `vpn request show`.
func runReqShow(c *cli.Ctx, a *cli.Args) int {
	r, err := enrol.LoadRequest(newStore(c), a.Str("name"), c.Now().Unix(), false)
	if err != nil {
		return c.Fail(err)
	}
	t, cm := r.Tunnel, r.Comment
	if t == "" {
		t = "(not specified)"
	}
	if cm == "" {
		cm = "-"
	}
	c.Printf("name:        %s\ntunnel:      %s\npublic key:  %s\nfingerprint: %s\nreceived:    %s\ncomment:     %s\n", r.Name, t, r.PublicKey, fp(r.PublicKey),
		time.Unix(r.Created, 0).Local().Format("2006-01-02 15:04:05"), cli.Safe(cm))
	return 0
}

// R-CLI-30 `vpn request deny`.
func runReqDeny(c *cli.Ctx, a *cli.Args) int {
	st := newStore(c)
	if _, err := enrol.LoadRequest(st, a.Str("name"), c.Now().Unix(), true); err != nil {
		return c.Fail(err)
	}
	if err := st.Remove(a.Str("name")); err != nil {
		return c.Fail(err)
	}
	c.Printf("denied and removed request '%s'\n", a.Str("name"))
	return 0
}

// rawPeerPolicy is the peer policy of --policy and --internet on the raw tunnel (R-ENR-8 step 4); nil when neither is given. The values were
// checked by enrol.PeerPolicy.
func rawPeerPolicy(tunnel *config.Map, policy string, internet bool) *config.Map {
	if policy == "" && !internet {
		return nil
	}
	var pol *config.Map
	if p := gmap(gget(tunnel, "policy")); p != nil && truthy(p) {
		pol = config.Clone(p).(*config.Map)
	} else {
		pol = newMap("default", "deny", "rules", []any{})
	}
	if _, ok := pol.Get("default"); !ok {
		pol.Set("default", "deny")
	}
	if _, ok := pol.Get("rules"); !ok {
		pol.Set("rules", []any{})
	}
	if policy != "" {
		pol.Set("default", strings.TrimPrefix(policy, "default:"))
	}
	rules := glist(gget(pol, "rules"))
	hasInet := func() bool {
		for _, r := range rules {
			if rm := gmap(r); rm != nil && gget(rm, "to") == any("internet") && gget(rm, "action") == any("permit") {
				return true
			}
		}
		return false
	}
	if internet && !hasInet() {
		rules = append(rules, newMap("action", "permit", "to", "internet"))
		pol.Set("rules", rules)
	}
	if !hasInet() {
		delKey(pol, "egress_ip")
	}
	return pol
}

// R-CLI-30, R-ENR-8 `vpn request approve`.
func runApprove(c *cli.Ctx, a *cli.Args) int {
	st := newStore(c)
	now := c.Now().Unix()
	req, err := enrol.LoadRequest(st, a.Str("name"), now, false)
	if err != nil {
		return c.Fail(err)
	}
	m, err := loadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	serverKey := func(t string) (string, string, error) {
		p := wgKeyPath(c, t, "public.key")
		k, err := readFirstLine(p)
		return k, p, err
	}
	ap, err := enrol.Approve(m, req, enrol.ApproveOpts{Tunnel: a.Str("tunnel"), IP: a.Str("ip"), Policy: a.Str("policy"), Internet: a.Bool("internet")}, serverKey)
	if err != nil {
		return c.Fail(err)
	}
	tname := ap.Tunnel.Name
	rawPolicyOf := func(cfg *config.Map) *config.Map {
		if t := findTunnel(cfg, tname); t != nil {
			return rawPeerPolicy(t.t, a.Str("policy"), a.Bool("internet"))
		}
		return nil
	}
	mut := func(cfg *config.Map) (string, error) {
		t := findTunnel(cfg, tname)
		if t == nil {
			return "", cli.Errorf("unknown tunnel '%s'", tname)
		}
		peer := newMap("name", req.Name, "ip", ap.IP.String(), "public_key", req.PublicKey)
		if pol := rawPolicyOf(cfg); pol != nil {
			peer.Set("policy", pol)
		}
		t.t.Set("peers", append(glist(gget(t.t, "peers")), peer))
		return fmt.Sprintf("added peer '%s' to %s", req.Name, tname), nil
	}
	// preview the resulting access (also validates before anything is touched)
	probe := config.Clone(m.Raw).(*config.Map)
	if _, err := mut(probe); err != nil {
		return c.Fail(err)
	}
	if errs := validate.Validate(probe); len(errs) > 0 {
		return c.Failf("cannot approve, config would be invalid:\n  - %s", strings.Join(errs, "\n  - "))
	}
	m2, err := model.Resolve(probe)
	if err != nil {
		return c.Fail(cli.Errorf("%v", err))
	}
	t2 := m2.Tunnel(tname)
	var peer2 *model.Peer
	for _, p := range t2.Peers {
		if p.Name == req.Name {
			peer2 = p
		}
	}
	policy := t2.EffectivePolicy(peer2)
	allowed := enrol.AllowedIPs(m2, t2, policy)

	c.Printf("approving '%s' into tunnel %s as %s/%d\n", req.Name, tname, ap.IP, ap.PrefixBits)
	c.Printf("fingerprint %s  (must match what the client read out)\n", fp(req.PublicKey))
	c.Println("effective access:")
	c.Println(strings.Join(enrol.PolicySummary(m2, policy), "\n"))
	if policy.HasInternet() && !a.Bool("yes") {
		if !confirm(c, "This peer gets INTERNET access through the firewall. Approve?") {
			return c.Failf("not approved (use --yes to confirm non-interactively)")
		}
	}
	psk := ""
	if a.Bool("psk") && !a.Bool("dry-run") {
		kg := wgKeyGen{c}
		if psk, err = kg.GenPSK(); err != nil {
			return c.Fail(err)
		}
		dir := filepath.Join(c.RP("/etc/dmz/wg"), tname)
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return c.Failf("cannot write %s: %s", dir, errno(err))
		}
		if err := atomicWrite(filepath.Join(dir, req.Name+".psk"), psk+"\n", 0o600); err != nil {
			return c.Failf("cannot write %s: %s", dir, errno(err))
		}
	}
	if rc := cli.Edit(c, a, mut); rc != 0 || a.Bool("dry-run") {
		return rc
	}
	resp, err := ap.Response(allowed, psk)
	if err != nil {
		return c.Fail(err)
	}
	blob := resp.Encode()
	if out := a.Str("out"); out != "" {
		mode := os.FileMode(0o644)
		if psk != "" {
			mode = 0o600
		}
		if err := atomicWrite(out, blob+"\n", mode); err != nil {
			return c.Failf("cannot write %s: %s", out, errno(err))
		}
		c.Printf("response written to %s\n", out)
	} else {
		c.Println("\n" + blob)
	}
	fmt.Fprintf(c.Stderr, "server fingerprint (tell the client): %s\n", fp(ap.ServerKey))
	_ = st.Remove(req.Name)
	return 0
}
