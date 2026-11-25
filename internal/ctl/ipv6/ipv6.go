// SPDX-License-Identifier: GPL-2.0-only

// Package ipv6 is `dmzctl ipv6 tunnel status | update`: the 6in4 tunnel to a broker (spec 13.11 R-CLI-27, 07-ipv6.md R-HE-6).
//
// The password of the broker is read from update.password_file (mode 0600) and is never printed, logged or stored.
package ipv6

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

func init() { cli.Register(Spec()) }

// Spec is the `ipv6` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "ipv6", Help: "IPv6: the 6in4 tunnel",
		Desc: "dmzctl ipv6 tunnel status | update: the 6in4 tunnel to a broker.\n\n" +
			"  dmzctl ipv6 tunnel status            device, addresses, route, a ping of the broker's IPv6 address, the last update result\n" +
			"  dmzctl ipv6 tunnel update            tell the broker our IPv4 address now\n" +
			"  dmzctl ipv6 tunnel update --if-changed   only when the WAN address changed since the last successful update (the timer's mode)\n",
		Subs: []*cli.Spec{{Name: "tunnel", Help: "status and broker update of the 6in4 tunnel", Subs: []*cli.Spec{
			{Name: "status", Help: "device, route, broker reachability, last update", Run: runStatus},
			{Name: "update", Help: "tell the broker our IPv4 address",
				Flags: []*cli.Flag{{Names: []string{"--if-changed"}, Dest: "if-changed", Kind: cli.Bool, Help: "only when the address changed since the last good update"}},
				Run:   runUpdate},
		}}},
	}
}

// Fetch asks the broker's update URL with HTTP basic auth and returns the (at most 512 bytes of the) answer; tests replace it.
var Fetch = fetch

func tunnel(c *cli.Ctx, a *cli.Args) (*model.Model, *model.Tunnel6, error) {
	m, err := ctlnet.LoadModel(c, a)
	if err != nil {
		return nil, nil, err
	}
	if m.Wan.TunnelOff {
		return m, nil, nil // R-HE-7: the callers say so and exit 0
	}
	if m.Wan.IPv6 == nil || m.Wan.IPv6.Mode != "tunnel" || m.Wan.IPv6.Tunnel == nil {
		return nil, nil, cli.Errorf("no 6in4 tunnel configured (wan.ipv6.mode: tunnel)")
	}
	return m, m.Wan.IPv6.Tunnel, nil
}

func statePath(c *cli.Ctx) string { return c.RP(paths.StateDir + "/he-update.json") }

// State is the last update: ip, when (unix seconds), ok, result.
type State struct {
	IP     string
	When   int64
	OK     bool
	Result string
	// HasResult is false when the file has no result.
	HasResult bool
	HasIP     bool
}

func readState(c *cli.Ctx) State {
	var raw map[string]any
	b, err := os.ReadFile(statePath(c))
	if err != nil || json.Unmarshal(b, &raw) != nil {
		return State{}
	}
	var s State
	s.IP, s.HasIP = raw["ip"].(string)
	if f, ok := raw["when"].(float64); ok {
		s.When = int64(f)
	}
	s.OK, _ = raw["ok"].(bool)
	s.Result, s.HasResult = raw["result"].(string)
	return s
}

func writeState(c *cli.Ctx, ip string, when int64, ok bool, result string) error {
	p := statePath(c)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return cli.Errorf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	text := fmt.Sprintf(`{"ip": %s, "when": %d, "ok": %t, "result": %s}`, pyQuote(ip), when, ok, pyQuote(result))
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		return cli.Errorf("cannot write %s: %s", p, ctlnet.Errno(err))
	}
	return nil
}

func pyQuote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			b.WriteString(`\"`)
		case r == '\\':
			b.WriteString(`\\`)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r == '\b':
			b.WriteString(`\b`)
		case r == '\f':
			b.WriteString(`\f`)
		case r < 0x20 || (r > 0x7e && r < 0x10000):
			fmt.Fprintf(&b, `\u%04x`, r)
		case r >= 0x10000:
			r -= 0x10000
			fmt.Fprintf(&b, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// readSecret is step 5 of R-HE-6: the first line of the password file, opened without following a symlink, refused when it belongs to
// another user than root or the caller, when group or others have any access, or when it is empty.
func readSecret(c *cli.Ctx, path string) (string, error) {
	p := c.RP(path)
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return "", cli.Errorf("password_file %s: %s", path, ctlnet.Errno(err))
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", cli.Errorf("password_file %s: %s", path, ctlnet.Errno(err))
	}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		if uid := int(sys.Uid); uid != 0 && uid != os.Geteuid() {
			return "", cli.Errorf("password_file %s: owned by uid %d; it must belong to root", path, uid)
		}
	}
	if mode := st.Mode().Perm(); mode&0o077 != 0 {
		return "", cli.Errorf("password_file %s: mode %04o; it must be 0600 (nobody else may read it)", path, uint32(mode))
	}
	b, _ := io.ReadAll(f)
	line, _, _ := strings.Cut(string(b), "\n")
	secret := strings.TrimSpace(line)
	if secret == "" {
		return "", cli.Errorf("password_file %s is empty", path)
	}
	return secret, nil
}

type addrInfo struct {
	Scope string `json:"scope"`
	Local string `json:"local"`
}

// wanIPv4 is the first global IPv4 address on the WAN device, or "".
func wanIPv4(c *cli.Ctx, wan string) string {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"ip", "-j", "-4", "addr", "show", "dev", wan}})
	var links []struct {
		AddrInfo []addrInfo `json:"addr_info"`
	}
	out := strings.TrimSpace(r.Stdout)
	if out == "" {
		out = "[]"
	}
	if json.Unmarshal([]byte(out), &links) != nil {
		return ""
	}
	for _, l := range links {
		for _, a := range l.AddrInfo {
			if a.Scope == "global" {
				return a.Local
			}
		}
	}
	return ""
}

// linkInfo is `ip -d -j link show dev <dev>`: the first link, or nil when the device does not exist.
type linkInfo struct {
	Operstate string `json:"operstate"`
	Linkinfo  struct {
		InfoData map[string]any `json:"info_data"`
	} `json:"linkinfo"`
}

func showLink(c *cli.Ctx, dev string) *linkInfo {
	r := c.ExecRaw(0, apply.Cmd{Argv: []string{"ip", "-d", "-j", "link", "show", "dev", dev}})
	var l []linkInfo
	if json.Unmarshal([]byte(r.Stdout), &l) != nil || len(l) == 0 {
		return nil
	}
	return &l[0]
}

// tunnelLocal is the Local= address the running sit device has ("any" = unset), or "" and false when the device does not exist.
func tunnelLocal(c *cli.Ctx, dev string) (string, bool) {
	l := showLink(c, dev)
	if l == nil || l.Linkinfo.InfoData == nil {
		return "", false
	}
	if v, ok := l.Linkinfo.InfoData["local"]; ok {
		return fmt.Sprint(v), true
	}
	return "any", true
}

// GoodWords are the broker answers that count as success.
var GoodWords = []string{"good", "nochg"}

// brokerRefused: HE.net answers "good 127.0.0.1" (or nochg) to a request it could not apply, so its second word is the loopback address (report-61).
func brokerRefused(answer string) bool {
	f := strings.Fields(answer)
	return len(f) > 1 && f[1] == "127.0.0.1"
}

// Update is the formula's do_update (R-HE-6): the exit code and the message. A user error (no update block, bad password file) is returned.
func Update(c *cli.Ctx, m *model.Model, t *model.Tunnel6, ifChanged bool) (int, string, error) {
	u := t.Update
	if u == nil {
		return 0, "", cli.Errorf("wan.ipv6.tunnel.update is not configured")
	}
	vip := ""
	if m.Ha != nil && m.Ha.VipWan != nil {
		vip = m.Ha.VipWan.Addr.String()
	}
	if m.Ha != nil { // a standby that registered its own address would pull the tunnel away from the active node (Q-V6-2)
		if st := ctlnet.ReadHAState(c); st != "MASTER" {
			if st == "" {
				st = "unknown"
			}
			return 0, fmt.Sprintf("this node is not the HA master (state %s); the broker is updated by the master only", st), nil
		}
	}
	ip := vip
	if ip == "" {
		ip = wanIPv4(c, m.Wan.Name)
	}
	if ip == "" && m.Wan.Addr != nil {
		ip = m.Wan.Addr.Addr.String()
	}
	if ip == "" {
		return 1, fmt.Sprintf("the WAN %s has no IPv4 address yet", m.Wan.Name), nil
	}
	dev := m.Wan.TunnelName()
	st := readState(c)
	if ifChanged && st.HasIP && st.IP == ip && st.OK && !brokerRefused(st.Result) { // a state written by 1.40.98 or older may hold ok true for good 127.0.0.1
		return 0, fmt.Sprintf("unchanged (%s), last update %s", ip, safeOrNone(st)), nil
	}
	if t.Local == nil { // follows the WAN address: re-point the tunnel's Local first
		if have, ok := tunnelLocal(c, dev); ok && have != ip && !(have == "any" && !m.Wan.DHCP && m.Wan.Addr == nil) {
			r := c.ExecRaw(0, apply.Cmd{Argv: []string{"ip", "tunnel", "change", dev, "local", ip}})
			if r.Code != 0 || r.Err != nil {
				return 1, fmt.Sprintf("cannot re-point %s to %s: %s", dev, ip, strings.TrimSpace(r.Stderr)), nil
			}
		}
	}
	secret, err := readSecret(c, u.PasswordFile)
	if err != nil {
		return 0, "", err
	}
	url := u.URL + "?hostname=" + u.TunnelID
	if vip != "" { // with HA the endpoint is the shared WAN address, whichever node asks
		url += "&myip=" + vip
	}
	ok := false
	var result, hint string
	body, err := Fetch(url, u.Username, secret)
	if err != nil {
		result = cli.Safe(err.Error())
	} else {
		word := ""
		if f := strings.Fields(body); len(f) > 0 {
			word = strings.ToLower(f[0])
		}
		for _, g := range GoodWords {
			ok = ok || word == g
		}
		result = truncate(cli.Safe(body), 80)
		if ok && brokerRefused(body) { // report-61: HE.net's answer to a request it could not apply; the endpoint was not set
			ok, hint = false, " (the broker could not apply the request: check update.tunnel_id, update.username and the key in password_file, the tunnel's Update Key on tunnelbroker.net)"
		}
	}
	if err := writeState(c, ip, c.Now().Unix(), ok, result); err != nil {
		return 0, "", err
	}
	if ok {
		return 0, fmt.Sprintf("%s: %s", ip, result), nil
	}
	return 1, fmt.Sprintf("%s: the broker did not accept the update: %s%s", ip, result, hint), nil
}

func safeOrNone(s State) string {
	if !s.HasResult {
		return "None"
	}
	return cli.Safe(s.Result)
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n])
}

// tunnelOff is what update and status say about a tunnel switched off (R-HE-7).
const tunnelOff = "the 6in4 tunnel is off (wan.ipv6.tunnel.enabled: false): nothing to do\n"

func runUpdate(c *cli.Ctx, a *cli.Args) int {
	m, t, err := tunnel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if t == nil {
		c.Printf(tunnelOff)
		return 0
	}
	rc, msg, err := Update(c, m, t, a.Bool("if-changed"))
	if err != nil {
		return c.Fail(err)
	}
	if rc != 0 {
		fmt.Fprintln(c.Stderr, msg)
	} else {
		c.Println(msg)
	}
	return rc
}

// noRedirect keeps the Authorization header from travelling: a redirect is an error (SR-002).
func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

func fetch(url, user, password string) (string, error) {
	if !strings.HasPrefix(strings.ToLower(url), "https://") {
		return "", cli.Errorf("the update URL must be https://")
	}
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return "", cli.Errorf("cannot reach the broker: %v", err)
	}
	req.SetBasicAuth(user, password)
	req.Header.Set("User-Agent", "dmzd")
	cl := &http.Client{Timeout: 20 * time.Second, CheckRedirect: noRedirect}
	resp, err := cl.Do(req)
	if err != nil {
		var ue interface{ Unwrap() error }
		reason := err
		if errors.As(err, &ue) {
			reason = ue.Unwrap()
		}
		return "", cli.Errorf("cannot reach the broker: %v", reason)
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return "", cli.Errorf("the broker answered HTTP %d", resp.StatusCode)
	}
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	return strings.TrimSpace(strings.ToValidUTF8(string(b), "�")), nil
}

var receivedRE = regexp.MustCompile(`(\d+) received`)

func runStatus(c *cli.Ctx, a *cli.Args) int {
	m, t, err := tunnel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	if t == nil {
		c.Printf(tunnelOff)
		return 0
	}
	dev := m.Wan.TunnelName()
	c.Printf("tunnel %s (%s): server %s, client %s, next hop %s, mtu %d\n", dev, t.Type, t.Server, t.Client, t.Server6, t.MTU)
	if l := showLink(c, dev); l != nil {
		d := l.Linkinfo.InfoData
		get := func(k, def string) string {
			if v, ok := d[k]; ok {
				if f, isNum := v.(float64); isNum {
					return strconv.FormatFloat(f, 'f', -1, 64)
				}
				return fmt.Sprint(v)
			}
			return def
		}
		op := l.Operstate
		if op == "" {
			op = "?"
		}
		c.Printf("  device   %s  local %s  remote %s  ttl %s\n", op, get("local", "any"), get("remote", "?"), get("ttl", "?"))
	} else {
		c.Println("  device   MISSING (networkd has not created it)")
	}
	pr := c.ExecRaw(0, apply.Cmd{Argv: []string{"ping", "-6", "-n", "-c", "2", "-W", "2", t.Server6.String()}})
	answers := "does not answer"
	if mm := receivedRE.FindStringSubmatch(pr.Stdout); mm != nil {
		if n, _ := strconv.Atoi(mm[1]); n != 0 {
			answers = "answers"
		}
	}
	c.Printf("  broker   %s %s (ping -6)\n", t.Server6, answers)
	rt := strings.TrimSpace(c.ExecRaw(0, apply.Cmd{Argv: []string{"ip", "-6", "route", "show", "default"}}).Stdout)
	if rt == "" {
		rt = "no IPv6 default route"
	}
	c.Printf("  default  %s\n", rt)
	var prefixes []string
	for _, l := range m.Lans {
		if l.IPv6 != nil {
			prefixes = append(prefixes, l.IPv6.Prefix.String())
		}
	}
	if len(prefixes) == 0 {
		c.Println("  routed   no LAN has an ipv6 prefix")
	} else {
		c.Printf("  routed   %s\n", strings.Join(prefixes, ", "))
	}
	if t.Update != nil {
		st := readState(c)
		when := "never"
		if st.When != 0 {
			now := float64(c.Now().UnixNano()) / 1e9
			when = cli.HumanAge(int64(now-float64(st.When))) + " ago"
		}
		res := "-"
		if st.HasResult {
			res = cli.Safe(st.Result)
		}
		ip := "-"
		if st.HasIP {
			ip = st.IP
		}
		bad := ""
		if st.HasResult && (!st.OK || brokerRefused(st.Result)) {
			bad = ", NOT ACCEPTED"
		}
		c.Printf("  update   last %s: %s (%s)%s; every 5 minutes by dmz-he-update.timer\n", when, res, ip, bad)
	} else {
		c.Println("  update   not configured (a static WAN address needs none)")
	}
	return 0
}
