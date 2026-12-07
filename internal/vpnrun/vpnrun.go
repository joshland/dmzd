// SPDX-License-Identifier: GPL-2.0-only

// Package vpnrun is the runtime of the VPN network namespaces: `dmz-vpn up|reload|down NAMESPACE` (R-CLI-36, R-VPN-10). It reads the state file the
// renderer wrote (internal/render/vpn.go) and converges the host to it, idempotently, with ip, wg and nft. Every side effect goes through Env, so
// the command sequence is a unit test that needs neither root nor the programs.
package vpnrun

import (
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
)

// Result is a finished command.
type Result struct {
	Code           int
	Stdout, Stderr string
}

// Env is the machine: running programs, reading files, the temporary file of `wg syncconf`.
type Env interface {
	// Run runs a program; the error is for a program that cannot run at all (not found), a non-zero exit is a Result.
	Run(argv []string) (Result, error)
	ReadFile(p string) ([]byte, error)
	Exists(p string) bool
	// TempFile writes data into a new 0600 file and returns its path and the function that removes it.
	TempFile(data []byte) (path string, remove func(), err error)
	// Logf writes one progress line (stderr).
	Logf(msg string)
}

// Error is a failure the command reports as `dmz-vpn: <message>` with exit 1.
type Error struct{ Msg string }

func (e *Error) Error() string { return e.Msg }

func fail(format string, a ...any) error { return &Error{fmt.Sprintf(format, a...)} }

// Peer, Tunnel and State are the fields of the per-namespace JSON that the runtime uses (08 R-VPN-10).
type Peer struct {
	Name       string   `json:"name"`
	PublicKey  string   `json:"public_key"`
	AllowedIPs []string `json:"allowed_ips"`
	Endpoint   *string  `json:"endpoint"`
	Keepalive  *int     `json:"keepalive"`
	HAGated    bool     `json:"ha_gated"` // Q-HA-6: a site peer only the HA MASTER holds
}

type Tunnel struct {
	Name       string   `json:"name"`
	ListenPort int      `json:"listen_port"`
	Address    string   `json:"address"`
	MTU        *int     `json:"mtu"`
	KeyFile    string   `json:"key_file"`
	PSKDir     string   `json:"psk_dir"`
	Routes     []string `json:"routes"`
	Peers      []Peer   `json:"peers"`
}

// Xfrm is an IPsec tunnel's XFRM interface (R-IPSEC-6): created beside charon (in the main namespace, on Dev, carrying IfID) and moved into the namespace.
type Xfrm struct {
	Name   string   `json:"name"`
	IfID   uint32   `json:"if_id"`
	Dev    string   `json:"dev"`
	MTU    int      `json:"mtu"`
	Routes []string `json:"routes"`
}

type State struct {
	Namespace  string   `json:"namespace"`
	VethHost   string   `json:"veth_host"`
	VethNS     string   `json:"veth_ns"`
	HostIP     string   `json:"host_ip"`
	NsIP       string   `json:"ns_ip"`
	Prefixlen  int      `json:"prefixlen"`
	HostConfig string   `json:"host_config"`
	HostRoutes []string `json:"host_routes"`
	NftFile    string   `json:"nft_file"`
	HAState    string   `json:"ha_state_file"` // Q-HA-6: the VRRP state file that gates the peers marked ha_gated
	Tunnels    []Tunnel `json:"tunnels"`
	Xfrm       []Xfrm   `json:"xfrm"` // R-IPSEC-6
}

// strerror is Python's OSError.strerror: the errno text with a capital.
func strerror(err error) string {
	var en syscall.Errno
	if errors.As(err, &en) {
		s := en.Error()
		return strings.ToUpper(s[:1]) + s[1:]
	}
	return err.Error()
}

// LoadState reads <dir>/<ns>.json.
func LoadState(env Env, dir, ns string) (*State, error) {
	p := filepath.Join(dir, ns+".json")
	b, err := env.ReadFile(p)
	if err != nil {
		return nil, fail("cannot read %s: %s", p, strerror(err))
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fail("%s: invalid JSON: %v", p, err)
	}
	if s.Namespace == "" {
		s.Namespace = ns
	}
	return &s, nil
}

// Runtime converges one namespace.
type Runtime struct {
	S   *State
	Env Env
	ns  string
}

func New(s *State, env Env) *Runtime { return &Runtime{S: s, Env: env, ns: s.Namespace} }

func (r *Runtime) run(check bool, argv ...string) (Result, error) {
	res, err := r.Env.Run(argv)
	if err != nil {
		return res, fail("%s: command not found", argv[0])
	}
	if check && res.Code != 0 {
		return res, fail("%s failed (%d): %s", strings.Join(argv, " "), res.Code, strings.TrimSpace(res.Stderr))
	}
	return res, nil
}

func (r *Runtime) nsr(check bool, cmd ...string) (Result, error) {
	return r.run(check, append([]string{"ip", "-n", r.ns}, cmd...)...)
}

func (r *Runtime) nsExists() (bool, error) {
	res, err := r.run(false, "ip", "-j", "netns", "list")
	if err != nil {
		return false, err
	}
	out := res.Stdout
	if strings.TrimSpace(out) == "" {
		out = "[]"
	}
	var l []map[string]any
	if json.Unmarshal([]byte(out), &l) == nil {
		for _, e := range l {
			if e["name"] == r.ns {
				return true, nil
			}
		}
		return false, nil
	}
	for _, line := range strings.Split(res.Stdout, "\n") { // older iproute2 without -j for netns
		if f := strings.Fields(line); len(f) > 0 && f[0] == r.ns {
			return true, nil
		}
	}
	return false, nil
}

func (r *Runtime) linkExists(name string, inNS bool) (bool, error) {
	cmd := []string{"ip"}
	if inNS {
		cmd = []string{"ip", "-n", r.ns}
	}
	res, err := r.run(false, append(cmd, "link", "show", name)...)
	return res.Code == 0 && err == nil, err
}

func (r *Runtime) ensureNS() error {
	ok, err := r.nsExists()
	if err != nil {
		return err
	}
	if !ok {
		r.Env.Logf("creating namespace " + r.ns)
		if _, err := r.run(true, "ip", "netns", "add", r.ns); err != nil {
			return err
		}
	}
	_, err = r.nsr(true, "link", "set", "lo", "up")
	return err
}

func (r *Runtime) enableForwarding() error {
	_, err := r.run(true, "ip", "netns", "exec", r.ns, "sysctl", "-qw", "net.ipv4.ip_forward=1")
	if err == nil && r.hasV6() {
		_, err = r.run(true, "ip", "netns", "exec", r.ns, "sysctl", "-qw", "net.ipv6.conf.all.forwarding=1")
	}
	return err
}

// hasV6 reports that some endpoint network behind a tunnel is IPv6 (R-VPN-32).
func (r *Runtime) hasV6() bool {
	for _, t := range r.S.Tunnels {
		for _, dst := range t.Routes {
			if strings.Contains(dst, ":") {
				return true
			}
		}
	}
	return false
}

// The fixed link-local next hops of the transit veth when a namespace carries IPv6 (R-VPN-32); render/vpn.go has the host end's side.
const (
	HostLinkLocal = "fe80::1"
	NsLinkLocal   = "fe80::2"
)

func (r *Runtime) ensureVeth() error {
	s := r.S
	vh, vn := s.VethHost, s.VethNS
	in, err := r.linkExists(vn, true)
	if err != nil {
		return err
	}
	if !in {
		host, err := r.linkExists(vh, false)
		if err != nil {
			return err
		}
		if host {
			if _, err := r.run(true, "ip", "link", "del", vh); err != nil {
				return err
			}
		}
		r.Env.Logf(fmt.Sprintf("creating veth %s <-> %s", vh, vn))
		if _, err := r.run(true, "ip", "link", "add", vh, "type", "veth", "peer", "name", vn, "netns", r.ns); err != nil {
			return err
		}
	}
	pl := strconv.Itoa(s.Prefixlen)
	steps := [][]string{
		{"ip", "-n", r.ns, "addr", "replace", s.NsIP + "/" + pl, "dev", vn},
		{"ip", "-n", r.ns, "link", "set", vn, "up"},
		{"ip", "link", "set", vh, "up"},
	}
	if r.hasV6() { // R-VPN-32: the IPv6 next hops are fixed link-local addresses, since an IPv6 route cannot take an IPv4 next hop (RTA_VIA is IPv4-only)
		steps = append(steps, []string{"ip", "-n", r.ns, "addr", "replace", NsLinkLocal + "/64", "dev", vn, "nodad"})
	}
	if s.HostConfig == "ip" {
		steps = append(steps, []string{"ip", "addr", "replace", s.HostIP + "/" + pl, "dev", vh})
		if r.hasV6() {
			steps = append(steps, []string{"ip", "addr", "replace", HostLinkLocal + "/64", "dev", vh, "nodad"})
		}
		for _, dst := range s.HostRoutes {
			via := s.NsIP
			if strings.Contains(dst, ":") {
				via = NsLinkLocal
			}
			steps = append(steps, []string{"ip", "route", "replace", dst, "via", via, "dev", vh})
		}
	}
	for _, c := range steps {
		if _, err := r.run(true, c...); err != nil {
			return err
		}
	}
	return nil
}

// wgConf is the `wg syncconf` file of one tunnel.
// haMaster is true when no peer is gated or the node's VRRP state is MASTER (Q-HA-6). A missing or unreadable state file is not MASTER:
// keepalived tells the notify script, which reloads this unit, as soon as the node takes over.
func (r *Runtime) haMaster() bool {
	if r.S.HAState == "" {
		return true
	}
	b, err := r.Env.ReadFile(r.S.HAState)
	return err == nil && strings.TrimSpace(string(b)) == "MASTER"
}

// R-VPN-11, R-VPN-13: the temporary wg config, with the peer's psk when the file exists
func (r *Runtime) wgConf(t *Tunnel) (string, error) {
	kb, err := r.Env.ReadFile(t.KeyFile)
	if err != nil {
		return "", fail("tunnel %s: cannot read private key %s: %s", t.Name, t.KeyFile, strerror(err))
	}
	out := []string{"[Interface]", "PrivateKey = " + strings.TrimSpace(string(kb)), "ListenPort = " + strconv.Itoa(t.ListenPort)}
	master := r.haMaster()
	for _, p := range t.Peers {
		// R-HA-20
		if p.HAGated && !master {
			r.Env.Logf(fmt.Sprintf("tunnel %s: peer %s is held by the HA master only (Q-HA-6), not configured here", t.Name, p.Name))
			continue
		}
		out = append(out, "", "[Peer]", "# "+p.Name, "PublicKey = "+p.PublicKey)
		if t.PSKDir != "" {
			psk := filepath.Join(t.PSKDir, p.Name+".psk")
			if r.Env.Exists(psk) {
				b, err := r.Env.ReadFile(psk)
				if err != nil {
					return "", fail("%s: %s", psk, strerror(err))
				}
				out = append(out, "PresharedKey = "+strings.TrimSpace(string(b)))
			}
		}
		out = append(out, "AllowedIPs = "+strings.Join(p.AllowedIPs, ", "))
		if p.Endpoint != nil && *p.Endpoint != "" {
			out = append(out, "Endpoint = "+*p.Endpoint)
		}
		if p.Keepalive != nil && *p.Keepalive != 0 {
			out = append(out, "PersistentKeepalive = "+strconv.Itoa(*p.Keepalive))
		}
	}
	return strings.Join(out, "\n") + "\n", nil
}

func (r *Runtime) ensureTunnel(t *Tunnel) error {
	name := t.Name
	in, err := r.linkExists(name, true)
	if err != nil {
		return err
	}
	if !in {
		main, err := r.linkExists(name, false)
		if err != nil {
			return err
		}
		if main {
			if _, err := r.run(true, "ip", "link", "del", name); err != nil {
				return err
			}
		}
		r.Env.Logf(fmt.Sprintf("creating wireguard %s in the main namespace, moving it into %s", name, r.ns))
		if _, err := r.run(true, "ip", "link", "add", name, "type", "wireguard"); err != nil {
			return err
		}
		if _, err := r.run(true, "ip", "link", "set", name, "netns", r.ns); err != nil {
			return err
		}
	}
	mtu := 1420
	if t.MTU != nil {
		mtu = *t.MTU
	}
	if _, err := r.nsr(true, "addr", "replace", t.Address, "dev", name); err != nil {
		return err
	}
	if _, err := r.nsr(true, "link", "set", name, "mtu", strconv.Itoa(mtu), "up"); err != nil {
		return err
	}
	conf, err := r.wgConf(t)
	if err != nil {
		return err
	}
	path, remove, err := r.Env.TempFile([]byte(conf))
	if err != nil {
		return fail("%s", err)
	}
	defer remove()
	_, err = r.run(true, "ip", "netns", "exec", r.ns, "wg", "syncconf", name, path)
	return err
}

// ensureXfrm is R-IPSEC-6 for one tunnel: the interface is made where charon runs (the main namespace: its SAs and policies are there), carries the tunnel's if_id,
// and is moved into the namespace, where the decrypted traffic appears and where it is addressed by the routes. An interface with another if_id is made again.
func (r *Runtime) ensureXfrm(x *Xfrm) error {
	in, err := r.linkExists(x.Name, true)
	if err != nil {
		return err
	}
	if in {
		res, _ := r.nsr(false, "-d", "link", "show", x.Name)
		if !strings.Contains(res.Stdout, "if_id "+strconv.FormatUint(uint64(x.IfID), 10)+" ") && !strings.Contains(res.Stdout, "if_id 0x"+strconv.FormatUint(uint64(x.IfID), 16)) {
			r.Env.Logf("recreating xfrm " + x.Name + ": another if_id")
			if _, err := r.nsr(true, "link", "del", x.Name); err != nil {
				return err
			}
			in = false
		}
	}
	if !in {
		main, err := r.linkExists(x.Name, false)
		if err != nil {
			return err
		}
		if main {
			if _, err := r.run(true, "ip", "link", "del", x.Name); err != nil {
				return err
			}
		}
		r.Env.Logf(fmt.Sprintf("creating xfrm %s (if_id %d) in the main namespace, moving it into %s", x.Name, x.IfID, r.ns))
		if _, err := r.run(true, "ip", "link", "add", x.Name, "type", "xfrm", "dev", x.Dev, "if_id", strconv.FormatUint(uint64(x.IfID), 10)); err != nil {
			return err
		}
		if _, err := r.run(true, "ip", "link", "set", x.Name, "netns", r.ns); err != nil {
			return err
		}
	}
	mtu := x.MTU
	if mtu == 0 {
		mtu = 1400
	}
	_, err = r.nsr(true, "link", "set", x.Name, "mtu", strconv.Itoa(mtu), "up")
	return err
}

// removeStaleXfrm deletes the XFRM interfaces of the namespace the state no longer names, in name order.
func (r *Runtime) removeStaleXfrm() error {
	want := map[string]bool{}
	for _, x := range r.S.Xfrm {
		want[x.Name] = true
	}
	res, err := r.nsr(false, "-j", "link", "show", "type", "xfrm")
	if err != nil {
		return err
	}
	var l []map[string]any
	out := res.Stdout
	if strings.TrimSpace(out) == "" {
		out = "[]"
	}
	var stale []string
	if json.Unmarshal([]byte(out), &l) == nil {
		for _, e := range l {
			if n, ok := e["ifname"].(string); ok && !want[n] {
				stale = append(stale, n)
			}
		}
	}
	sort.Strings(stale)
	for _, n := range stale {
		r.Env.Logf("removing stale xfrm " + n)
		if _, err := r.nsr(true, "link", "del", n); err != nil {
			return err
		}
	}
	return nil
}

func (r *Runtime) removeStaleTunnels() error {
	want := map[string]bool{}
	for _, t := range r.S.Tunnels {
		want[t.Name] = true
	}
	res, err := r.nsr(false, "-j", "link", "show", "type", "wireguard")
	if err != nil {
		return err
	}
	var l []map[string]any
	out := res.Stdout
	if strings.TrimSpace(out) == "" {
		out = "[]"
	}
	var stale []string
	if json.Unmarshal([]byte(out), &l) == nil {
		for _, e := range l {
			if n, ok := e["ifname"].(string); ok && !want[n] {
				stale = append(stale, n)
			}
		}
	}
	sort.Strings(stale)
	for _, n := range dedup(stale) {
		r.Env.Logf("removing stale tunnel " + n)
		if _, err := r.nsr(true, "link", "del", n); err != nil {
			return err
		}
	}
	return nil
}

func dedup(l []string) []string {
	var out []string
	for i, s := range l {
		if i == 0 || s != l[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func (r *Runtime) ensureRoutes() error {
	s := r.S
	order := []string{"default"}
	want := map[string][]string{"default": {"via", s.HostIP, "dev", s.VethNS}}
	for _, t := range s.Tunnels {
		for _, dst := range t.Routes {
			if _, ok := want[dst]; !ok {
				order = append(order, dst)
			}
			want[dst] = []string{"dev", t.Name}
		}
	}
	for _, x := range s.Xfrm { // R-IPSEC-6: the far networks of an IPsec tunnel
		for _, dst := range x.Routes {
			if _, ok := want[dst]; !ok {
				order = append(order, dst)
			}
			want[dst] = []string{"dev", x.Name}
		}
	}
	for _, dst := range order {
		if _, err := r.nsr(true, append([]string{"route", "replace", dst}, want[dst]...)...); err != nil {
			return err
		}
	}
	if r.hasV6() { // R-VPN-32: IPv6 replies leave through the host end of the veth by its link-local address (an IPv6 route takes no IPv4 next hop)
		if _, err := r.nsr(true, "-6", "route", "replace", "default", "via", HostLinkLocal, "dev", s.VethNS); err != nil {
			return err
		}
	}
	res, err := r.nsr(false, "-j", "-4", "route", "show", "proto", "boot")
	if err != nil {
		return err
	}
	var l []map[string]any
	out := res.Stdout
	if strings.TrimSpace(out) == "" {
		out = "[]"
	}
	if json.Unmarshal([]byte(out), &l) != nil {
		return nil
	}
	for _, e := range l {
		dst, _ := e["dst"].(string)
		if _, ok := want[dst]; !ok {
			r.Env.Logf("removing stale route " + dst)
			if _, err := r.nsr(true, "route", "del", dst); err != nil {
				return err
			}
		}
	}
	return nil
}

// R-FW-37: dmz-vpn up|reload loads the namespace's ruleset
func (r *Runtime) loadNft() error {
	f := r.S.NftFile
	if !r.Env.Exists(f) {
		return fail("missing %s", f)
	}
	_, err := r.run(true, "ip", "netns", "exec", r.ns, "nft", "-f", f)
	return err
}

// Converge is up and reload (R-VPN-10): the ruleset goes in right after the namespace exists (it matches interface names, so the devices need not)
// and forwarding is switched on last: a failure anywhere leaves a namespace that forwards nothing.
func (r *Runtime) Converge() error {
	if err := r.ensureNS(); err != nil {
		return err
	}
	if err := r.loadNft(); err != nil {
		return err
	}
	if err := r.ensureVeth(); err != nil {
		return err
	}
	for i := range r.S.Tunnels {
		if err := r.ensureTunnel(&r.S.Tunnels[i]); err != nil {
			return err
		}
	}
	if err := r.removeStaleTunnels(); err != nil {
		return err
	}
	for i := range r.S.Xfrm {
		if err := r.ensureXfrm(&r.S.Xfrm[i]); err != nil {
			return err
		}
	}
	if err := r.removeStaleXfrm(); err != nil {
		return err
	}
	if err := r.ensureRoutes(); err != nil {
		return err
	}
	return r.enableForwarding()
}

// Down deletes the namespace and the host end of the veth.
func (r *Runtime) Down() error {
	ok, err := r.nsExists()
	if err != nil {
		return err
	}
	if ok {
		r.Env.Logf("deleting namespace " + r.ns)
		if _, err := r.run(true, "ip", "netns", "del", r.ns); err != nil {
			return err
		}
	}
	has, err := r.linkExists(r.S.VethHost, false)
	if err != nil {
		return err
	}
	if has {
		_, err = r.run(false, "ip", "link", "del", r.S.VethHost)
	}
	return err
}

// Main is `dmz-vpn ARGS`: the exit status. stateDir is the default of --state-dir.
func Main(args []string, env Env, defaultStateDir string, stderr func(string)) int {
	action, ns, dir, done, code := parseArgs(args, defaultStateDir, stderr)
	if done {
		return code
	}
	st, err := LoadState(env, dir, ns)
	if err == nil {
		rt := New(st, env)
		switch action {
		case "down":
			err = rt.Down()
		default:
			err = rt.Converge()
		}
	}
	if err != nil {
		stderr("dmz-vpn: " + err.Error() + "\n")
		return 1
	}
	return 0
}

const usage = "usage: dmz-vpn [-h] [--state-dir STATE_DIR] {up,reload,down} namespace\n"

func parseArgs(args []string, def string, stderr func(string)) (action, ns, dir string, done bool, code int) {
	dir = def
	var pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "--help":
			stderr(usage + "\ndmz-vpn: bring a VPN network namespace up/down/reload (used by dmz-vpn@.service).\n")
			return "", "", "", true, 0
		case a == "--state-dir":
			if i+1 >= len(args) {
				stderr(usage + "dmz-vpn: error: argument --state-dir: expected one argument\n")
				return "", "", "", true, 2
			}
			i++
			dir = args[i]
		case strings.HasPrefix(a, "--state-dir="):
			dir = strings.TrimPrefix(a, "--state-dir=")
		case strings.HasPrefix(a, "-") && a != "-":
			stderr(usage + "dmz-vpn: error: unrecognized arguments: " + a + "\n")
			return "", "", "", true, 2
		default:
			pos = append(pos, a)
		}
	}
	if len(pos) < 2 {
		stderr(usage + "dmz-vpn: error: the following arguments are required: action, namespace\n")
		return "", "", "", true, 2
	}
	if pos[0] != "up" && pos[0] != "reload" && pos[0] != "down" {
		stderr(usage + fmt.Sprintf("dmz-vpn: error: argument action: invalid choice: '%s' (choose from 'up', 'reload', 'down')\n", pos[0]))
		return "", "", "", true, 2
	}
	if len(pos) > 2 {
		stderr(usage + "dmz-vpn: error: unrecognized arguments: " + strings.Join(pos[2:], " ") + "\n")
		return "", "", "", true, 2
	}
	return pos[0], pos[1], dir, false, 0
}
