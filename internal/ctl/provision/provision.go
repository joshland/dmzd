// SPDX-License-Identifier: GPL-2.0-only

// Package provision is `dmzctl provision start|off|status|terraform` (R-CLI-73, R-CLI-74, Q-CLI-18): the bootstrap provisioning mode that follows the
// fast takeover. While it is on, sshd runs, webbs listens on the management address behind its login code (R-WEB-65), the installer account exists
// (R-SEC-46), and /var/lib/dmz/provision.json records the window. `off` undoes all of it; the expiry does the same through a transient timer.
package provision

import (
	"encoding/json"
	"git.ashbyte.com/Firewallers/dmzd/internal/certpin"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/api"
	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/installer"
	webbsctl "git.ashbyte.com/Firewallers/dmzd/internal/ctl/webbs"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() { cli.Register(Spec()) }

// Paths, names and limits. Files are written below DMZ_ROOT.
const (
	StateFile  = "/var/lib/dmz/provision.json"
	TokenFile  = "/var/lib/dmz/provision-terraform.token"
	TokensDB   = "/etc/dmz/api-tokens.json"
	apiCert    = "/etc/dmz/api.crt"
	hostKeyGlb = "/etc/ssh/ssh_host_*_key.pub"
	Timer      = "dmz-provision-expire"
	Port       = 8444
	APIPort    = 8443
	// RuleComment marks the runtime rule in the input chain (R-WEB-65).
	RuleComment = "dmzd-provision"
	// ResumeUnit runs `dmzctl provision reinsert` at boot; enabled by start, disabled by the end (packaging/arch/dmz-provision-resume.service)
	ResumeUnit = "dmz-provision-resume.service"
	cmdTimeout = 20 * time.Second
)

var geteuid = os.Geteuid

// State is /var/lib/dmz/provision.json: nothing secret (R-CLI-73).
type State struct {
	Start   time.Time `json:"start"`
	Expires time.Time `json:"expires"`
	Address string    `json:"address"`
	Iface   string    `json:"iface"`
	Net     string    `json:"net"`
	URL     string    `json:"url"`
	Handle  int       `json:"nft_handle"`
}

// ReadState reads the state file below root; nil when provisioning is off (no file or an unreadable one).
func ReadState(root string) *State {
	p := StateFile
	if root != "" {
		p = filepath.Join(root, StateFile)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var s State
	if json.Unmarshal(b, &s) != nil {
		return nil
	}
	return &s
}

// Spec is the `provision` group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "provision", Root: cli.RootYes, Help: "bootstrap provisioning mode: ssh, webbs and the Terraform token on the management address (root; R-CLI-73)",
		Desc: "dmzctl provision: the mode that follows the fast takeover (Q-CLI-18).\n\n" +
			"  dmzctl provision start --address IP [--for 24h]   sshd, webbs on IP:8444, the firewall opening, the installer account, for the window (24h default, 7d at most)\n" +
			"  dmzctl provision off                              end it: webbs off, the opening removed, the installer account removed\n" +
			"  dmzctl provision status [--json]                  the webbs URL and codes, ssh host key fingerprints, the API certificate pin\n" +
			"  dmzctl provision terraform [--address IP]         an apply-scope API token (0600 file) and the bootstrap document\n\n" +
			"The doctor warns while provisioning is on.\n",
		Subs: []*cli.Spec{
			{Name: "start", Help: "start provisioning mode (refreshes the window when it is on)",
				Flags: []*cli.Flag{
					{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "IP", Help: "the management address of this box (required)"},
					{Names: []string{"--for"}, Dest: "for", Kind: cli.String, Metavar: "DURATION", Help: "the window (default 24h, at most 7d)"}},
				Run: runStart},
			{Name: "off", Help: "end provisioning mode (idempotent)", Run: runOff},
			{Name: "reinsert", Help: "put the firewall opening of webbs back after an apply rebuilt the ruleset (run by the apply)", Run: runReinsert},
			{Name: "status", Help: "what a browser or workstation needs",
				Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "one JSON object"}},
				Run:   runStatus},
			{Name: "terraform", Help: "create the apply token and print the bootstrap document",
				Flags: []*cli.Flag{{Names: []string{"--address"}, Dest: "address", Kind: cli.String, Metavar: "IP", Help: "the management address (default: the one provisioning runs on)"}},
				Run:   runTerraform},
		},
	}
}

func needRoot(c *cli.Ctx, what string) bool {
	if c.Root() == "" && geteuid() != 0 {
		c.Failf("%s needs root: run: sudo dmzctl %s", what, what)
		return false
	}
	return true
}

func sh(c *cli.Ctx, argv ...string) cli.Result { return c.ExecRaw(cmdTimeout, apply.Cmd{Argv: argv}) }

type addrInfo struct {
	Local     string `json:"local"`
	Prefixlen int    `json:"prefixlen"`
}

// findIface returns the interface that holds ip and the network of that address, from `ip -j addr`.
func findIface(c *cli.Ctx, ip netip.Addr) (iface, network string, err error) {
	r := sh(c, "ip", "-j", "addr", "show")
	if r.Err != nil {
		return "", "", cli.Errorf("ip -j addr failed: %s", strings.TrimSpace(r.Stderr+" "+r.Err.Error()))
	}
	var l []struct {
		Ifname   string     `json:"ifname"`
		AddrInfo []addrInfo `json:"addr_info"`
	}
	if err := json.Unmarshal([]byte(r.Stdout), &l); err != nil {
		return "", "", cli.Errorf("ip -j addr: unreadable output: %v", err)
	}
	for _, i := range l {
		for _, a := range i.AddrInfo {
			if x, e := netip.ParseAddr(a.Local); e == nil && x == ip {
				return i.Ifname, netip.PrefixFrom(x, a.Prefixlen).Masked().String(), nil
			}
		}
	}
	return "", "", cli.Errorf("%s is not an address of this box (no interface holds it): give the management address", ip)
}

var handleRE = regexp.MustCompile(`# handle (\d+)`)

// insertRule is the runtime opening of R-WEB-65, inserted as the emergency listener's rule is (R-CLI-58): at the top of `input`, found again by handle.
func insertRule(c *cli.Ctx, iface, network string) (int, error) {
	fam := "ip"
	if p, err := netip.ParsePrefix(network); err == nil && p.Addr().Is6() {
		fam = "ip6"
	}
	r := sh(c, "nft", "--echo", "--handle", "insert", "rule", "inet", "dmz", "input", "iifname", iface, fam, "saddr", network,
		"tcp", "dport", strconv.Itoa(Port), "accept", "comment", RuleComment)
	if r.Err != nil {
		return 0, cli.Errorf("could not insert the firewall opening for tcp/%d: %s", Port, strings.TrimSpace(r.Stderr+" "+r.Err.Error()))
	}
	m := handleRE.FindStringSubmatch(r.Stdout)
	if m == nil {
		return 0, cli.Errorf("could not insert the firewall opening: nft did not report its handle")
	}
	return strconv.Atoi(m[1])
}

// deleteRule removes every rule of the input chain that carries RuleComment, found by listing the chain now: a saved handle is never trusted, because
// nft reuses handles after the ruleset is rebuilt and a stale one could name another rule. The handle argument is kept for the state file only.
func deleteRule(c *cli.Ctx, _ int) {
	r := sh(c, "nft", "-a", "list", "chain", "inet", "dmz", "input")
	if r.Err != nil {
		return // no table or chain: nothing of ours is left
	}
	for _, line := range strings.Split(r.Stdout, "\n") {
		if !strings.Contains(line, `comment "`+RuleComment+`"`) {
			continue
		}
		if m := handleRE.FindStringSubmatch(line); m != nil {
			sh(c, "nft", "delete", "rule", "inet", "dmz", "input", "handle", m[1])
		}
	}
}

// runReinsert is R-WEB-65 and R-CLI-73: what provisioning needs is put back. The engine runs it after `reload nftables` while provisioning is on (the
// rebuilt ruleset lost the opening of tcp/8444), and dmz-provision-resume.service runs it at boot: webbs and both expiry timers are transient units, so
// after a reboot webbs is gone and nothing would end provisioning or remove the installer account (local KVM test 2026-11-22). Each part is checked and
// only what is missing is started again, for the time that is left. A window that is over is ended (the account removed). Nothing happens when off.
func runReinsert(c *cli.Ctx, _ *cli.Args) int {
	if !needRoot(c, "reinsert") {
		return 1
	}
	st := ReadState(c.Root())
	if st == nil {
		return 0
	}
	if expired(c, st) {
		return 0
	}
	deleteRule(c, st.Handle)
	h, err := insertRule(c, st.Iface, st.Net)
	if err != nil {
		return c.Fail(err)
	}
	st.Handle = h
	if err := writeState(c, st); err != nil {
		return c.Fail(err)
	}
	c.Printf("provisioning: the opening of tcp/%d on %s from %s is back\n", Port, st.Iface, st.Net)
	left := st.Expires.Sub(c.Now())
	if !webbsctl.Active(c) {
		if err := mintWebbsToken(c); err != nil { // the credential was in /run: a reboot lost it, so a new token replaces the old (R-SEC-48)
			c.Printf("warning: no apply token for webbs (%v): the page saves drafts only\n", err)
		}
		if rc := webbsctl.OnWith(c, net.JoinHostPort(st.Address, strconv.Itoa(Port)), left, webbsOpts()); rc != 0 {
			c.Printf("warning: webbs did not start again: dmzctl provision start --address %s\n", st.Address)
		}
	}
	if sh(c, "systemctl", "is-active", "--quiet", Timer+".timer").Err != nil {
		armExpiry(c, left)
	}
	installer.Rearm(c)
	return 0
}

// armExpiry (re)starts the transient timer that ends provisioning after d.
func armExpiry(c *cli.Ctx, d time.Duration) {
	sh(c, "systemctl", "stop", Timer+".timer")
	if r := sh(c, "systemd-run", "--unit="+Timer, "--on-active="+strconv.Itoa(int(d.Seconds()))+"s", "--timer-property=AccuracySec=1s",
		"/usr/bin/dmzctl", "provision", "off"); r.Err != nil {
		c.Printf("warning: the expiry timer did not start (%v): run `dmzctl provision off` when the box is configured\n", r.Err)
	}
}

func writeState(c *cli.Ctx, s *State) error {
	p := c.RP(StateFile)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return err
	}
	b, _ := json.MarshalIndent(s, "", "  ")
	return os.WriteFile(p, append(b, '\n'), 0o644)
}

func runStart(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "provision start") {
		return 1
	}
	if a.Str("address") == "" {
		return c.Failf("provision start needs --address IP (the management address of this box)")
	}
	ip, err := netip.ParseAddr(a.Str("address"))
	if err != nil || ip.IsUnspecified() || ip.IsLoopback() || ip.IsMulticast() {
		return c.Failf("--address %q is not a usable IP address (a host name, a wildcard and loopback are refused)", a.Str("address"))
	}
	d, err := installer.ParseFor(a.Str("for"))
	if err != nil {
		return c.Fail(err)
	}
	iface, network, err := findIface(c, ip)
	if err != nil {
		return c.Fail(err)
	}
	start := c.Now().UTC()
	if old := ReadState(c.Root()); old != nil { // a second start refreshes: the old rule and unit go first
		deleteRule(c, old.Handle)
		if !old.Start.IsZero() {
			start = old.Start
		}
	}
	if webbsctl.Active(c) {
		webbsctl.Off(c)
	}
	if r := sh(c, "systemctl", "enable", "--now", "sshd.service"); r.Err != nil {
		return c.Fail(cli.Errorf("sshd did not start: %s", strings.TrimSpace(r.Stderr+" "+r.Err.Error())))
	}
	// R-SEC-46: the installer account first, so the webbs unit runs as it (webbs mode picks it); the bare-box rule does not apply here
	if rc := installer.Enable(c, d, true); rc != 0 {
		return rc
	}
	listen := net.JoinHostPort(ip.String(), strconv.Itoa(Port))
	if err := mintWebbsToken(c); err != nil { // R-SEC-48: before the unit starts, which loads the credential
		endAll(c, nil)
		return c.Fail(err)
	}
	if rc := webbsctl.OnWith(c, listen, d, webbsOpts()); rc != 0 {
		endAll(c, nil)
		return rc
	}
	h, err := insertRule(c, iface, network)
	if err != nil {
		endAll(c, nil)
		return c.Fail(err)
	}
	st := &State{Start: start, Expires: c.Now().Add(d).UTC(), Address: ip.String(), Iface: iface, Net: network,
		URL: "https://" + listen + "/", Handle: h}
	if err := writeState(c, st); err != nil {
		endAll(c, st)
		return c.Fail(err)
	}
	armExpiry(c, d)
	sh(c, "systemctl", "enable", ResumeUnit) // R-CLI-73: back after a reboot (best effort: an older package has no such unit)
	c.Printf("provisioning mode is on until %s\n  webbs:  %s (login code: dmzctl provision status)\n  opened: tcp/%d on %s from %s\n",
		st.Expires.Format(time.RFC3339), st.URL, Port, iface, network)
	return 0
}

// endAll undoes everything start may have done, whatever is there; st (or the state file) names the rule.
func endAll(c *cli.Ctx, st *State) {
	if st == nil {
		st = ReadState(c.Root())
	}
	if st != nil {
		deleteRule(c, st.Handle)
	}
	webbsctl.Off(c)
	installer.Disable(c)
	sh(c, "systemctl", "stop", Timer+".timer")
	sh(c, "systemctl", "disable", ResumeUnit)
	_ = os.Remove(c.RP(StateFile))
	_ = os.Remove(c.RP(paths.ProvisionTokens)) // R-SEC-48: the token is revoked with its file; the listener closes within its 5 s check
	_ = os.Remove(c.RP(paths.ProvisionWebbsCred))
}

// mintWebbsToken is R-SEC-48: a fresh token file that holds one apply-scope token for the webbs unit (the old file, and so any old token, goes first),
// and its secret in the root-only credential file the unit loads. The secret is printed nowhere.
func mintWebbsToken(c *cli.Ctx) error {
	db := c.RP(paths.ProvisionTokens)
	if err := os.MkdirAll(filepath.Dir(db), 0o755); err != nil {
		return err
	}
	_ = os.Remove(db)
	secret, _, err := (&api.Tokens{Path: db}).Create("provision-webbs", "apply")
	if err != nil {
		return cli.Errorf("the webbs apply token: %v", err)
	}
	cred := c.RP(paths.ProvisionWebbsCred)
	if err := os.MkdirAll(filepath.Dir(cred), 0o755); err != nil {
		return err
	}
	_ = os.Remove(cred)
	f, err := os.OpenFile(cred, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.WriteString(secret + "\n"); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// webbsOpts are the provisioning additions of the webbs unit (R-WEB-73).
func webbsOpts() webbsctl.Opts {
	return webbsctl.Opts{Credential: paths.ProvisionWebbsCred, APIURL: "https://" + paths.ProvisionAPIListen}
}

func runOff(c *cli.Ctx, _ *cli.Args) int {
	if !needRoot(c, "provision off") {
		return 1
	}
	endAll(c, nil)
	c.Println("provisioning mode is off")
	return 0
}

// expired ends provisioning when its window is over and says so; it returns whether it did.
func expired(c *cli.Ctx, st *State) bool {
	if st == nil || c.Now().Before(st.Expires) {
		return false
	}
	endAll(c, st)
	c.Printf("provisioning mode expired at %s and was ended\n", st.Expires.Format(time.RFC3339))
	return true
}

// StatusDoc is the object of `provision status --json`.
type StatusDoc struct {
	On          bool     `json:"on"`
	Expires     string   `json:"expires,omitempty"`
	URL         string   `json:"url,omitempty"`
	LoginCode   string   `json:"webbs_login_code,omitempty"`
	PairingCode string   `json:"pairing_code,omitempty"`
	Pairing     bool     `json:"pairing"`
	SSHHostKeys []string `json:"ssh_host_keys"`
	APICertPin  string   `json:"api_cert_pin,omitempty"`
	Installer   string   `json:"installer_account"`
}

func runStatus(c *cli.Ctx, a *cli.Args) int {
	st := ReadState(c.Root())
	if st != nil && !c.Now().Before(st.Expires) {
		if c.Root() == "" && geteuid() != 0 { // the cleanup takes root; the report does not
			c.Printf("provisioning mode expired at %s: run sudo dmzctl provision off\n", st.Expires.Format(time.RFC3339))
		} else {
			expired(c, st)
		}
		st = nil
	}
	doc := StatusDoc{On: st != nil, Installer: "not enabled", SSHHostKeys: hostKeys(c)}
	if installer.AccountExists(c.Root(), installer.InstallerUser) {
		doc.Installer = "enabled (console only; default password in R-SEC-44)"
	}
	if st != nil {
		doc.Expires, doc.URL = st.Expires.Format(time.RFC3339), st.URL
		if an := webbsctl.ReadAnnouncement(c); an != nil {
			doc.LoginCode, doc.PairingCode, doc.Pairing = an.WebbsCode, an.PairingCode, an.Pairing
		}
	}
	if pin, err := certpin.FromFile(c.RP(apiCert)); err == nil {
		doc.APICertPin = pin
	}
	if a.Bool("json") {
		b, _ := json.MarshalIndent(doc, "", "  ")
		c.Println(string(b))
		return 0
	}
	if !doc.On {
		c.Println("provisioning mode: off")
	} else {
		c.Printf("provisioning mode: on until %s\n  webbs URL:     %s\n", doc.Expires, doc.URL)
		if doc.LoginCode != "" {
			c.Println("  login code:    " + doc.LoginCode)
		} else {
			c.Println("  login code:    used or not written yet")
		}
		if doc.Pairing {
			c.Println("  pairing code:  " + doc.PairingCode)
		} else {
			c.Println("  pairing mode:  off")
		}
	}
	for _, k := range doc.SSHHostKeys {
		c.Println("  ssh host key:  " + k)
	}
	if doc.APICertPin != "" {
		c.Println("  API cert pin:  " + doc.APICertPin)
	} else {
		c.Println("  API cert pin:  no API certificate yet")
	}
	c.Println("  installer:     " + doc.Installer)
	return 0
}

// hostKeys lists the `ssh-keygen -lf` line of each public host key.
func hostKeys(c *cli.Ctx) []string {
	files, _ := filepath.Glob(c.RP(hostKeyGlb))
	out := []string{}
	for _, f := range files {
		if r := sh(c, "ssh-keygen", "-lf", f); r.Err == nil {
			out = append(out, strings.TrimSpace(r.Stdout))
		}
	}
	return out
}

func runTerraform(c *cli.Ctx, a *cli.Args) int {
	if !needRoot(c, "provision terraform") {
		return 1
	}
	st := ReadState(c.Root())
	if expired(c, st) {
		st = nil
	}
	addr := a.Str("address")
	if addr == "" && st != nil {
		addr = st.Address
	}
	if ip, err := netip.ParseAddr(addr); err != nil || ip.IsUnspecified() || ip.IsLoopback() {
		return c.Failf("provision terraform needs --address IP (the management address) when provisioning mode is off")
	}
	if err := os.MkdirAll(filepath.Dir(c.RP(TokensDB)), 0o755); err != nil {
		return c.Fail(err)
	}
	secret, t, err := (&api.Tokens{Path: c.RP(TokensDB)}).Create("provision-terraform", "apply")
	if err != nil {
		return c.Fail(cli.Errorf("token: %v", err))
	}
	tf := c.RP(TokenFile)
	if err := os.MkdirAll(filepath.Dir(tf), 0o755); err != nil {
		return c.Fail(err)
	}
	if err := os.WriteFile(tf, []byte(secret+"\n"), 0o600); err != nil {
		return c.Fail(err)
	}
	_ = os.Chmod(tf, 0o600) // an existing file keeps its old mode through WriteFile
	doc := map[string]string{"endpoint": "https://" + net.JoinHostPort(addr, strconv.Itoa(APIPort)), "token_file": TokenFile, "token_id": t.ID, "api_cert_pin_sha256": ""}
	if pin, err := certpin.FromFile(c.RP(apiCert)); err == nil {
		doc["api_cert_pin_sha256"] = pin
	}
	b, _ := json.MarshalIndent(doc, "", "  ")
	c.Println(string(b))
	// Gap (R-CLI-74): the API listener is not switched on here; it needs `dmzd serve --listen` (a unit drop-in) and a daemon restart.
	c.Printf("An apply-scope token was written to %s (mode 0600; the secret is not printed).\nThe API listener is not started by this command: run dmzd with --listen %s (systemctl edit dmzd; ExecStart=/usr/bin/dmzd serve --listen %s), then systemctl restart dmzd.\n",
		TokenFile, addr, addr)
	return 0
}
