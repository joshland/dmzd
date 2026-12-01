// SPDX-License-Identifier: GPL-2.0-only

// Package vpn is `dmzctl vpn` (R-CLI-28 to R-CLI-34): inspection of the namespaces, tunnels and peers, enrolment requests and their approval,
// clients, sites, policies and server keys. The model and policy rules are in spec 08; the edits go through the config-edit pipeline of
// R-CLI-6 (cli.Edit), the shared formats are R-CLI-5.
package vpn

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

func init() { cli.Register(Spec()) }

func ef(extra ...*cli.Flag) []*cli.Flag { return append(extra, cli.EditFlags()...) }

func flag(dest string, kind cli.Kind, help string, names ...string) *cli.Flag {
	return &cli.Flag{Names: names, Dest: dest, Kind: kind, Help: help}
}

func arg(name string) *cli.Arg { return &cli.Arg{Name: name, N: cli.One} }

// Spec is the `dmzctl vpn` command group.
func Spec() *cli.Spec {
	return &cli.Spec{Name: "vpn", Root: cli.RootYes, Help: "WireGuard: namespaces, clients, sites, policy, keys", Subs: []*cli.Spec{
		{Name: "status", Help: "tunnels, peers, handshakes, traffic", Flags: []*cli.Flag{flag("ns", cli.String, "", "--ns")}, Run: runStatus},
		{Name: "init", Help: "create a VPN namespace (optionally with its first tunnel)",
			Flags: ef(flag("transit", cli.String, "transit /30 (default: next free in 10.99.255.0/24)", "--transit"),
				flag("tunnel", cli.String, "also create this tunnel", "--tunnel"),
				flag("port", cli.Int, "", "--port"),
				flag("address", cli.String, "tunnel address CIDR (default: next free /24 in 10.99.0.0/16)", "--address"),
				flag("endpoint", cli.String, "public host:port clients connect to", "--endpoint")),
			Args: []*cli.Arg{arg("ns")}, Run: runInit},
		{Name: "ns", Help: "inspect and enter namespaces", Subs: []*cli.Spec{
			{Name: "list", Help: "namespaces and their state", Run: runNsList},
			{Name: "shell", Help: "a shell inside a namespace", Args: []*cli.Arg{arg("ns")}, Run: runNsShell},
			{Name: "exec", Help: "run a command inside a namespace", Args: []*cli.Arg{arg("ns"), {Name: "command", N: cli.Star}}, Run: runNsExec},
		}},
		{Name: "ping", Help: "ping a host from inside a namespace",
			Flags: []*cli.Flag{{Names: []string{"-c", "--count"}, Dest: "count", Kind: cli.Int, Default: "4"}}, Args: []*cli.Arg{arg("ns"), arg("host")}, Run: runPing},
		{Name: "trace", Help: "trace a host from inside a namespace", Args: []*cli.Arg{arg("ns"), arg("host")}, Run: runTrace},
		{Name: "request", Help: "enrollment requests (client-generated keys, admin approval)", Subs: []*cli.Spec{
			{Name: "import", Help: "store a request blob from a client", Args: []*cli.Arg{{Name: "file", Help: "file or - for stdin", N: cli.One}}, Run: runReqImport},
			{Name: "add", Help: "register a public key by hand (phones, devices without dmz-client)", Flags: []*cli.Flag{
				{Names: []string{"--name"}, Dest: "name", Kind: cli.String, Required: true},
				{Names: []string{"--pubkey"}, Dest: "pubkey", Kind: cli.String, Required: true},
				flag("tunnel", cli.String, "", "--tunnel"), flag("comment", cli.String, "", "--comment")}, Run: runReqAdd},
			{Name: "list", Help: "pending requests", Run: runReqList},
			{Name: "show", Help: "one pending request", Args: []*cli.Arg{arg("name")}, Run: runReqShow},
			{Name: "approve", Help: "add the peer and produce the response blob", Flags: ef(
				flag("tunnel", cli.String, "", "--tunnel"),
				&cli.Flag{Names: []string{"--ip"}, Dest: "ip", Kind: cli.String, Default: "auto", Help: "auto (default) or an address in the tunnel subnet"},
				flag("policy", cli.String, "default:allow | default:deny (peer-specific copy of the tunnel policy)", "--policy"),
				flag("internet", cli.Bool, "also permit internet access (full routing, masqueraded)", "--internet"),
				flag("psk", cli.Bool, "generate a preshared key for this peer", "--psk"),
				flag("out", cli.String, "write the response blob here instead of stdout", "--out"),
				flag("yes", cli.Bool, "confirm internet access without asking", "--yes")),
				Args: []*cli.Arg{arg("name")}, Run: runApprove},
			{Name: "deny", Help: "discard a pending request", Args: []*cli.Arg{arg("name")}, Run: runReqDeny},
		}},
		{Name: "client", Help: "remote-access clients", Subs: []*cli.Spec{
			{Name: "list", Help: "clients", Run: runClientList},
			{Name: "show", Help: "one client", Args: []*cli.Arg{arg("name")}, Run: runClientShow},
			{Name: "rm", Help: "remove a client", Flags: cli.EditFlags(), Args: []*cli.Arg{arg("name")}, Run: runClientRm},
			{Name: "rotate", Help: "replace a client's public key", Flags: ef(&cli.Flag{Names: []string{"--pubkey"}, Dest: "pubkey", Kind: cli.String, Required: true}),
				Args: []*cli.Arg{arg("name")}, Run: runClientRotate},
		}},
		{Name: "site", Help: "site-to-site peers", Subs: []*cli.Spec{
			{Name: "add", Help: "add a site", Flags: ef(
				&cli.Flag{Names: []string{"--endpoint"}, Dest: "endpoint", Kind: cli.String, Required: true, Help: "the remote's host:port"},
				&cli.Flag{Names: []string{"--pubkey"}, Dest: "pubkey", Kind: cli.String, Required: true},
				&cli.Flag{Names: []string{"--remote"}, Dest: "remote", Kind: cli.String, Required: true, Help: "remote prefixes, comma separated"},
				flag("tunnel", cli.String, "add as another peer of an existing tunnel", "--tunnel"),
				flag("ns", cli.String, "namespace group (default s2s)", "--ns"),
				flag("isolate", cli.Bool, "hard isolation: its own namespace and veth", "--isolate"),
				flag("bird", cli.Bool, "exchange routes with bird (BGP)", "--bird"),
				flag("asn", cli.Int, "remote AS number (with --bird)", "--asn"),
				flag("ip", cli.String, "the remote's address inside the tunnel", "--ip"),
				flag("address", cli.String, "our tunnel address CIDR (default: next free /30 in 172.31.0.0/16)", "--address"),
				flag("port", cli.Int, "our listen port", "--port")), Args: []*cli.Arg{arg("name")}, Run: runSiteAdd},
			{Name: "list", Help: "sites", Run: runSiteList},
			{Name: "show", Help: "one site", Flags: []*cli.Flag{flag("remote", cli.Bool, "print what the OTHER end must configure", "--remote")},
				Args: []*cli.Arg{arg("name")}, Run: runSiteShow},
			{Name: "rm", Help: "remove a site", Flags: cli.EditFlags(), Args: []*cli.Arg{arg("name")}, Run: runSiteRm},
		}},
		{Name: "policy", Help: "tunnel/peer firewall policy", Subs: []*cli.Spec{
			{Name: "show", Help: "a policy", Flags: []*cli.Flag{flag("peer", cli.Bool, "TARGET is a peer (when a tunnel has the same name)", "--peer")},
				Args: []*cli.Arg{{Name: "target", N: cli.One, Help: "tunnel or peer name"}}, Run: runPolicyShow},
			{Name: "set", Help: "change a policy (rules are numbered from 1, see `policy show`)", Flags: ef(
				flag("peer", cli.Bool, "", "--peer"),
				&cli.Flag{Names: []string{"--default"}, Dest: "default", Kind: cli.String, Choices: []string{"allow", "deny"}},
				&cli.Flag{Names: []string{"--add-rule"}, Dest: "add-rule", Kind: cli.Append, Metavar: "RULE", Help: "'permit|deny TARGET [proto[/ports]]', e.g. 'permit lan tcp/22,443'"},
				flag("position", cli.Int, "insert --add-rule at this position instead of appending", "--position"),
				&cli.Flag{Names: []string{"--del-rule"}, Dest: "del-rule", Kind: cli.Append, Metavar: "N"},
				&cli.Flag{Names: []string{"--inbound-default"}, Dest: "inbound-default", Kind: cli.String, Choices: []string{"allow", "deny"}},
				&cli.Flag{Names: []string{"--add-inbound-rule"}, Dest: "add-inbound-rule", Kind: cli.Append, Metavar: "RULE", Help: "'permit|deny SOURCE [proto[/ports]]' (LAN -> peers)"},
				&cli.Flag{Names: []string{"--del-inbound-rule"}, Dest: "del-inbound-rule", Kind: cli.Append, Metavar: "N"},
				flag("egress-ip", cli.String, "WAN address for masqueraded internet traffic, or 'none'", "--egress-ip"),
				&cli.Flag{Names: []string{"--internet-allow-private"}, Dest: "internet-allow-private", Kind: cli.String, Choices: []string{"true", "false"}}),
				Args: []*cli.Arg{arg("target")}, Run: runPolicySet},
		}},
		{Name: "key", Help: "server tunnel keys", Subs: []*cli.Spec{
			{Name: "show-public", Help: "the public key of a tunnel", Args: []*cli.Arg{arg("tunnel")}, Run: runKeyShow},
			{Name: "rotate", Help: "new server key for a tunnel", Flags: []*cli.Flag{
				flag("force", cli.Bool, "rotate even under HA (copy the key to the peer node!)", "--force"),
				flag("no-apply", cli.Bool, "", "--no-apply"),
				flag("keep-old", cli.Bool, "keep private.key.prev after a successful rotation (by default it is deleted)", "--keep-old")},
				Args: []*cli.Arg{arg("tunnel")}, Run: runKeyRotate},
		}},
		{Name: "access", Help: "who can reach what (LAN / internet / other tunnels)",
			Flags: []*cli.Flag{flag("internet", cli.Bool, "only peers with internet egress", "--internet")}, Run: runAccess},
		{Name: "explain", Help: "evaluate one flow against the compiled policy", Flags: []*cli.Flag{
			{Names: []string{"--to"}, Dest: "to", Kind: cli.String, Required: true, Metavar: "IP"},
			{Names: []string{"--proto"}, Dest: "proto", Kind: cli.String, Default: "tcp", Choices: []string{"tcp", "udp", "icmp"}},
			flag("port", cli.Int, "", "--port"),
			{Names: []string{"--from"}, Dest: "from", Kind: cli.String, Metavar: "IP", Help: "source address of the packet (Q-FW-4)"}},
			Args: []*cli.Arg{{Name: "peer", N: cli.One, Help: "peer name (or tunnel name for the tunnel-level policy)"}}, Run: runExplain},
		{Name: "map", Help: "draw namespaces, tunnels and peers",
			Flags: []*cli.Flag{{Names: []string{"--format"}, Dest: "format", Kind: cli.String, Default: "text", Choices: []string{"text", "mermaid", "dot"}}}, Run: runMap},
	}}
}

// ---- loading ----

// loadModel is the validated model of the configured gateway.yml (the formula's common.model).
func loadModel(c *cli.Ctx, a *cli.Args) (*model.Model, error) {
	path := c.ConfigPath(a)
	cfg, err := cli.LoadConfig(path)
	if err != nil {
		return nil, err
	}
	if errs := validate.Validate(cfg); len(errs) > 0 {
		return nil, cli.Errorf("%s is invalid:\n  - %s", path, strings.Join(errs, "\n  - "))
	}
	m, err := model.Resolve(cfg)
	if err != nil {
		return nil, cli.Errorf("%v", err)
	}
	return m, nil
}

// withModel runs f on the model, or fails with the load error.
func withModel(c *cli.Ctx, a *cli.Args, f func(m *model.Model) int) int {
	m, err := loadModel(c, a)
	if err != nil {
		return c.Fail(err)
	}
	return f(m)
}

func names(m *model.Model) string {
	var n []string
	for _, ns := range m.Namespaces {
		n = append(n, ns.Name)
	}
	return orNone(n)
}

func orNone(l []string) string {
	if len(l) == 0 {
		return "none"
	}
	return strings.Join(l, ", ")
}

// ---- raw config walking (common vpn.py iter_tunnels and friends) ----

func gmap(v any) *config.Map { m, _ := v.(*config.Map); return m }
func glist(v any) []any      { l, _ := v.([]any); return l }
func gget(m *config.Map, k string) any {
	if m == nil {
		return nil
	}
	v, _ := m.Get(k)
	return v
}
func gstr(m *config.Map, k string) string {
	if v := gget(m, k); v != nil {
		return validate.Str(v)
	}
	return ""
}

// truthy is Python truthiness of a loaded value.
func truthy(v any) bool { return validate.Truthy(v) }

func newMap(kv ...any) *config.Map {
	m := config.NewMap()
	for i := 0; i < len(kv); i += 2 {
		m.Set(kv[i], kv[i+1])
	}
	return m
}

// delKey removes a key from a Map (config.Map has no delete): the map is rebuilt without it.
func delKey(m *config.Map, k string) {
	n := config.NewMap()
	for _, key := range m.Keys() {
		if key == any(k) {
			continue
		}
		v, _ := m.Get(key)
		n.Set(key, v)
	}
	*m = *n
}

type tref struct {
	group string
	ns, t *config.Map
}

type pref struct {
	tref
	p *config.Map
}

func tunnelsOf(cfg *config.Map) []tref {
	var out []tref
	vpn := gmap(gget(cfg, "vpn"))
	if vpn == nil {
		return nil
	}
	for _, g := range vpn.Keys() {
		ns := gmap(gget(vpn, fmt.Sprint(g)))
		if ns == nil {
			continue
		}
		for _, tv := range glist(gget(ns, "tunnels")) {
			if t := gmap(tv); t != nil {
				out = append(out, tref{fmt.Sprint(g), ns, t})
			}
		}
	}
	return out
}

func peersOf(cfg *config.Map) []pref {
	var out []pref
	for _, t := range tunnelsOf(cfg) {
		for _, pv := range glist(gget(t.t, "peers")) {
			if p := gmap(pv); p != nil {
				out = append(out, pref{t, p})
			}
		}
	}
	return out
}

func findTunnel(cfg *config.Map, name string) *tref {
	for _, t := range tunnelsOf(cfg) {
		if gget(t.t, "name") == any(name) {
			t := t
			return &t
		}
	}
	return nil
}

func findPeer(cfg *config.Map, name string) *pref {
	for _, p := range peersOf(cfg) {
		if gget(p.p, "name") == any(name) {
			p := p
			return &p
		}
	}
	return nil
}

// removeFrom returns l without the element x (by identity).
func removeFrom(l []any, x *config.Map) []any {
	out := make([]any, 0, len(l))
	for _, e := range l {
		if gmap(e) != x {
			out = append(out, e)
		}
	}
	return out
}

// ifaceOf parses an `a.b.c.d/n` (or bare address) value as Python's IPv4Interface does.
func ifaceOf(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil && p.Addr().Is4() {
		return p, true
	}
	if a, err := netip.ParseAddr(s); err == nil && a.Is4() {
		return netip.PrefixFrom(a, 32), true
	}
	return netip.Prefix{}, false
}

// ---- files ----

// atomicWrite writes through a temporary file in the same directory (R-CLI-6 step 7).
func atomicWrite(path string, data string, mode os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(data), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readFirstLine(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func errno(err error) string {
	if pe, ok := err.(*os.PathError); ok {
		err = pe.Err
	}
	s := err.Error()
	if s != "" {
		s = strings.ToUpper(s[:1]) + s[1:]
	}
	return s
}

func wgKeyPath(c *cli.Ctx, tunnel, file string) string {
	return filepath.Join(c.RP("/etc/dmz/wg"), tunnel, file)
}
