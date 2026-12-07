// SPDX-License-Identifier: GPL-2.0-only

package vpnrun

import (
	"encoding/json"
	"errors"
	"os"
	"reflect"
	"strings"
	"syscall"
	"testing"
)

// fakeEnv is a recording Env with canned ip output, mirroring testdata/plan.py.
type fakeEnv struct {
	files    map[string]string
	have     bool // the namespace, its links, a stale tunnel and a stale route exist
	ns       string
	tunnels  []string
	cmds     [][]string
	logs     []string
	confs    []string
	notFound string
	failOn   string // a command prefix that exits 3
}

func (f *fakeEnv) Run(argv []string) (Result, error) {
	f.cmds = append(f.cmds, append([]string(nil), argv...))
	if argv[0] == f.notFound {
		return Result{}, errors.New("not found")
	}
	j := strings.Join(argv, " ")
	if f.failOn != "" && strings.HasPrefix(j, f.failOn) {
		return Result{Code: 3, Stderr: " boom\n"}, nil
	}
	has := func(s string) bool { return strings.Contains(" "+j+" ", " "+s+" ") }
	switch {
	case strings.HasPrefix(j, "ip -j netns list"):
		if f.have {
			return Result{Stdout: `[{"name":"` + f.ns + `"}]`}, nil
		}
		return Result{Stdout: "[]"}, nil
	case len(argv) >= 3 && argv[len(argv)-3] == "link" && argv[len(argv)-2] == "show" && !has("-j"):
		if f.have {
			return Result{}, nil
		}
		return Result{Code: 1}, nil
	case has("-j") && has("wireguard"):
		if f.have {
			var l []map[string]string
			for _, n := range append(append([]string{}, f.tunnels...), "stale0") {
				l = append(l, map[string]string{"ifname": n})
			}
			b, _ := json.Marshal(l)
			return Result{Stdout: string(b)}, nil
		}
		return Result{Stdout: "[]"}, nil
	case has("route") && has("show"):
		if f.have {
			return Result{Stdout: `[{"dst":"default"},{"dst":"192.0.2.0/24"}]`}, nil
		}
		return Result{Stdout: "[]"}, nil
	case has("syncconf"):
		b, _ := os.ReadFile(argv[len(argv)-1])
		f.confs = append(f.confs, string(b))
		f.cmds[len(f.cmds)-1][len(argv)-1] = "<WGCONF>"
	}
	return Result{}, nil
}

func (f *fakeEnv) ReadFile(p string) ([]byte, error) {
	if s, ok := f.files[p]; ok {
		return []byte(s), nil
	}
	return nil, &os.PathError{Op: "open", Path: p, Err: syscall.ENOENT}
}
func (f *fakeEnv) Exists(p string) bool { _, ok := f.files[p]; return ok }
func (f *fakeEnv) TempFile(data []byte) (string, func(), error) {
	d, err := os.CreateTemp("", ".wg-")
	if err != nil {
		return "", nil, err
	}
	d.Write(data)
	d.Close()
	return d.Name(), func() { os.Remove(d.Name()) }, nil
}
func (f *fakeEnv) Logf(m string) { f.logs = append(f.logs, m) }

const stateJSON = `{"version":1,"namespace":"hq","host_config":"networkd","veth_host":"vh-hq","veth_ns":"host0","host_ip":"10.200.0.1","ns_ip":"10.200.0.2","prefixlen":30,
"host_routes":["10.8.0.0/24"],"nft_file":"/etc/dmz/vpn/hq.nft",
"tunnels":[{"name":"wg-hq","listen_port":51820,"address":"10.8.0.1/24","mtu":1420,"key_file":"/etc/dmz/wg/wg-hq/private.key","psk_dir":"/etc/dmz/wg/wg-hq",
"routes":["10.8.0.0/24","10.9.0.0/24"],"peers":[{"name":"a","public_key":"PUB","allowed_ips":["10.8.0.2/32"],"endpoint":"1.2.3.4:51820","keepalive":25}]}]}`

func newFake() *fakeEnv {
	return &fakeEnv{ns: "hq", tunnels: []string{"wg-hq"}, files: map[string]string{
		"/etc/dmz/vpn/hq.json": stateJSON, "/etc/dmz/vpn/hq.nft": "x", "/etc/dmz/wg/wg-hq/private.key": " KEY\n", "/etc/dmz/wg/wg-hq/a.psk": "PSK\n",
	}}
}

func TestUp_RVPN10_FreshSequence(t *testing.T) {
	f := newFake()
	var errs strings.Builder
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(s string) { errs.WriteString(s) }); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errs.String())
	}
	var got []string
	for _, c := range f.cmds {
		got = append(got, strings.Join(c, " "))
	}
	want := []string{
		"ip -j netns list", "ip netns add hq", "ip -n hq link set lo up", "ip netns exec hq nft -f /etc/dmz/vpn/hq.nft",
		"ip -n hq link show host0", "ip link show vh-hq",
		"ip link add vh-hq type veth peer name host0 netns hq", "ip -n hq addr replace 10.200.0.2/30 dev host0", "ip -n hq link set host0 up", "ip link set vh-hq up",
		"ip -n hq link show wg-hq", "ip link show wg-hq", "ip link add wg-hq type wireguard", "ip link set wg-hq netns hq",
		"ip -n hq addr replace 10.8.0.1/24 dev wg-hq", "ip -n hq link set wg-hq mtu 1420 up", "ip netns exec hq wg syncconf wg-hq <WGCONF>",
		"ip -n hq -j link show type wireguard", "ip -n hq -j link show type xfrm",
		"ip -n hq route replace default via 10.200.0.1 dev host0", "ip -n hq route replace 10.8.0.0/24 dev wg-hq", "ip -n hq route replace 10.9.0.0/24 dev wg-hq",
		"ip -n hq -j -4 route show proto boot", "ip netns exec hq sysctl -qw net.ipv4.ip_forward=1",
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("commands\n got %q\nwant %q", got, want)
	}
	wantLogs := []string{"creating namespace hq", "creating veth vh-hq <-> host0", "creating wireguard wg-hq in the main namespace, moving it into hq"}
	if !reflect.DeepEqual(f.logs, wantLogs) {
		t.Errorf("logs %q", f.logs)
	}
	wantConf := "[Interface]\nPrivateKey = KEY\nListenPort = 51820\n\n[Peer]\n# a\nPublicKey = PUB\nPresharedKey = PSK\nAllowedIPs = 10.8.0.2/32\nEndpoint = 1.2.3.4:51820\nPersistentKeepalive = 25\n"
	if len(f.confs) != 1 || f.confs[0] != wantConf {
		t.Errorf("conf %q", f.confs)
	}
}

func TestReload_RVPN10_RemovesStale(t *testing.T) {
	f := newFake()
	f.have = true
	if rc := Main([]string{"reload", "hq"}, f, "/etc/dmz/vpn", func(string) {}); rc != 0 {
		t.Fatal(rc)
	}
	if want := []string{"removing stale tunnel stale0", "removing stale route 192.0.2.0/24"}; !reflect.DeepEqual(f.logs, want) {
		t.Errorf("logs %q", f.logs)
	}
}

func TestDown_RVPN10(t *testing.T) {
	f := newFake()
	f.have = true
	if rc := Main([]string{"down", "hq"}, f, "/etc/dmz/vpn", func(string) {}); rc != 0 {
		t.Fatal(rc)
	}
	last := strings.Join(f.cmds[len(f.cmds)-1], " ")
	if last != "ip link del vh-hq" || !reflect.DeepEqual(f.logs, []string{"deleting namespace hq"}) {
		t.Errorf("%q %q", last, f.logs)
	}
}

func TestErrors_RCLI36(t *testing.T) {
	cases := []struct {
		name  string
		setup func(*fakeEnv)
		want  string
	}{
		{"unreadable", func(f *fakeEnv) { delete(f.files, "/etc/dmz/vpn/hq.json") }, "dmz-vpn: cannot read /etc/dmz/vpn/hq.json: No such file or directory\n"},
		{"badjson", func(f *fakeEnv) { f.files["/etc/dmz/vpn/hq.json"] = "{" }, "dmz-vpn: /etc/dmz/vpn/hq.json: invalid JSON: "},
		{"notfound", func(f *fakeEnv) { f.notFound = "ip" }, "dmz-vpn: ip: command not found\n"},
		{"failed", func(f *fakeEnv) { f.failOn = "ip netns add" }, "dmz-vpn: ip netns add hq failed (3): boom\n"},
		{"nft", func(f *fakeEnv) { delete(f.files, "/etc/dmz/vpn/hq.nft") }, "dmz-vpn: missing /etc/dmz/vpn/hq.nft\n"},
		{"key", func(f *fakeEnv) { delete(f.files, "/etc/dmz/wg/wg-hq/private.key") },
			"dmz-vpn: tunnel wg-hq: cannot read private key /etc/dmz/wg/wg-hq/private.key: No such file or directory\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFake()
			c.setup(f)
			var errs strings.Builder
			if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(s string) { errs.WriteString(s) }); rc != 1 {
				t.Fatalf("rc %d", rc)
			}
			if !strings.HasPrefix(errs.String(), c.want) {
				t.Errorf("got %q want prefix %q", errs.String(), c.want)
			}
		})
	}
}

func TestUsage(t *testing.T) {
	for _, a := range [][]string{{}, {"up"}, {"sideways", "x"}, {"up", "x", "y"}, {"--state-dir"}} {
		if rc := Main(a, newFake(), "/d", func(string) {}); rc != 2 {
			t.Errorf("%v: rc %d", a, rc)
		}
	}
	if rc := Main([]string{"--help"}, newFake(), "/d", func(string) {}); rc != 0 {
		t.Error("help")
	}
	f := newFake()
	f.files["/other/hq.json"] = stateJSON
	if rc := Main([]string{"--state-dir", "/other", "down", "hq"}, f, "/d", func(string) {}); rc != 0 {
		t.Error("--state-dir")
	}
}

// R-VPN-32. TestUp_RVPN32_IPv6DefaultViaLinkLocal: with an IPv6 endpoint network the namespace gets the link-local pair and its IPv6 default goes
// through the host end's link-local address, never `via inet <ipv4>` (the kernel refuses RTA_VIA on an IPv6 route, run 664, report-30).
func TestUp_RVPN32_IPv6DefaultViaLinkLocal(t *testing.T) {
	f := newFake()
	f.files["/etc/dmz/vpn/hq.json"] = strings.Replace(stateJSON, `"10.9.0.0/24"]`, `"10.9.0.0/24","2001:db8:9::/64"]`, 1)
	var errs strings.Builder
	if rc := Main([]string{"up", "hq"}, f, "/etc/dmz/vpn", func(s string) { errs.WriteString(s) }); rc != 0 {
		t.Fatalf("rc %d: %s", rc, errs.String())
	}
	var got []string
	for _, c := range f.cmds {
		got = append(got, strings.Join(c, " "))
	}
	all := "\n" + strings.Join(got, "\n") + "\n"
	for _, w := range []string{
		"\nip -n hq addr replace fe80::2/64 dev host0 nodad\n",
		"\nip -n hq -6 route replace default via fe80::1 dev host0\n",
		"\nip -n hq route replace 2001:db8:9::/64 dev wg-hq\n",
	} {
		if !strings.Contains(all, w) {
			t.Errorf("missing %q in%s", w, all)
		}
	}
	if strings.Contains(all, "via inet") {
		t.Errorf("an IPv6 route takes no IPv4 next hop:%s", all)
	}
}
