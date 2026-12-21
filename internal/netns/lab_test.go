// SPDX-License-Identifier: GPL-2.0-only

package netns

import (
	"bufio"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/model"
	"git.ashbyte.com/Firewallers/dmzd/internal/mwan"
	"git.ashbyte.com/Firewallers/dmzd/internal/render"
)

// How a lab gets its privileges (A-4c). Three ways, tried in order by TestMain:
//
//  1. DMZD_NETNS_INNER=1: the process is already where namespaces can be made (the re-executed test binary below, or a caller that arranged it).
//  2. root that can `ip netns add` (the privileged CI container, a root shell): the labs are made on the host kernel and removed afterwards.
//  3. anyone else, when `unshare -Urnm` works: the test binary re-runs itself inside a user, network and mount namespace (root there, /run a private tmpfs), so a
//     developer without privileges runs the same tests and nothing outside the sandbox is touched.
//
// When none works the tests skip with the reason, unless DMZD_REQUIRE_NETNS=1 (the CI job), which turns a skip into a failure.

const (
	envInner   = "DMZD_NETNS_INNER"
	envHelper  = "DMZD_NETNS_HELPER"
	envArgs    = "DMZD_NETNS_ARGS"
	envRequire = "DMZD_REQUIRE_NETNS"
)

var skipReason string // set by TestMain when no lab can be made

func TestMain(m *testing.M) {
	if mode := os.Getenv(envHelper); mode != "" {
		os.Exit(helperMain(mode, strings.Fields(os.Getenv(envArgs))))
	}
	if os.Getenv(envInner) == "1" {
		os.Exit(m.Run())
	}
	for _, tool := range []string{"ip", "nft"} {
		if _, err := exec.LookPath(tool); err != nil {
			skipReason = tool + " is not installed"
			os.Exit(m.Run())
		}
	}
	if os.Geteuid() == 0 && canMakeNamespaces() {
		os.Setenv(envInner, "1")
		os.Exit(m.Run())
	}
	if _, err := exec.LookPath("unshare"); err != nil {
		skipReason = "not root with namespace rights, and unshare is not installed"
		os.Exit(m.Run())
	}
	if err := exec.Command("unshare", "-Urnm", "true").Run(); err != nil {
		skipReason = "not root with namespace rights, and `unshare -Urnm` (an unprivileged user namespace) is refused: " + err.Error()
		os.Exit(m.Run())
	}
	args := append([]string{"-Urnm", "sh", "-c", `mount -t tmpfs none /run && mkdir -p /run/netns && exec "$0" "$@"`, os.Args[0]}, os.Args[1:]...)
	cmd := exec.Command("unshare", args...)
	cmd.Env = append(os.Environ(), envInner+"=1")
	cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
	if err := cmd.Run(); err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			os.Exit(ee.ExitCode())
		}
		fmt.Fprintln(os.Stderr, "netns: cannot re-run in a sandbox:", err)
		os.Exit(1)
	}
	os.Exit(0)
}

func canMakeNamespaces() bool {
	name := fmt.Sprintf("dmzprobe%d", os.Getpid())
	if err := exec.Command("ip", "netns", "add", name).Run(); err != nil {
		return false
	}
	_ = exec.Command("ip", "netns", "del", name).Run()
	return true
}

// kernelNeeds is a scratch ruleset that uses what the rendered ones use beyond tables and chains: connection tracking, limit, log and NAT.
const kernelNeeds = `table inet dmzprobe {
    chain input {
        type filter hook input priority filter; policy accept;
        ct state invalid drop
        limit rate 10/second accept
        log prefix "p: " group 1
    }
    chain post {
        type nat hook postrouting priority srcnat;
        masquerade
    }
}
`

var kernelOnce sync.Once

// probeKernel sets skipReason when the kernel cannot load those features (a host whose module directory is gone after a kernel update, a minimal kernel). A
// real fault in a rendered ruleset still fails its own load; this only separates "this machine cannot run the tier" from it.
func probeKernel() {
	name := fmt.Sprintf("dmzkern%d", os.Getpid())
	if out, err := exec.Command("ip", "netns", "add", name).CombinedOutput(); err != nil {
		skipReason = "cannot make a namespace: " + strings.TrimSpace(string(out))
		return
	}
	defer func() { _ = exec.Command("ip", "netns", "del", name).Run() }()
	cmd := exec.Command("ip", "netns", "exec", name, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader(kernelNeeds)
	if out, err := cmd.CombinedOutput(); err != nil {
		skipReason = "this kernel cannot load nf_tables ct, limit, log and nat expressions (nft_ct, nft_limit, nft_log, nft_masq: modules missing?): " + strings.TrimSpace(string(out))
	}
}

// canReject is whether this kernel loads nft's reject expressions (nft_reject_inet), which no other lab needs; a host without the module still runs the
// rest of the rule matrix (R-FW-55).
func (l *lab) canReject() bool {
	cmd := exec.Command("ip", "netns", "exec", l.router, "nft", "-f", "-")
	cmd.Stdin = strings.NewReader("table inet dmzrej { chain c { type filter hook input priority filter; policy accept; tcp dport 9 reject with tcp reset; udp dport 9 reject with icmpx admin-prohibited; } }\n")
	if cmd.Run() != nil {
		return false
	}
	_ = exec.Command("ip", "netns", "exec", l.router, "nft", "delete", "table", "inet", "dmzrej").Run()
	return true
}

func needLab(t *testing.T) {
	t.Helper()
	if skipReason == "" {
		kernelOnce.Do(probeKernel)
	}
	if skipReason == "" {
		return
	}
	if os.Getenv(envRequire) == "1" {
		t.Fatalf("the netns tier cannot run here and %s=1: %s", envRequire, skipReason)
	}
	t.Skip("netns tier skipped: " + skipReason)
}

// seg is one host namespace wired to the router by a veth pair: the router end `rif` (named as the ruleset names it) and the host end eth0.
type seg struct {
	name  string   // namespace suffix
	rif   string   // the router's interface
	raddr string   // its address with prefix
	addrs []string // the host's addresses on eth0 (prefix), then on lo (the first, /32 ones)
	lo    []string // addresses on lo (a far server)
	via   string   // the host's default gateway, empty: none
	route []string // "prefix via gw" routes of the host
}

type lab struct {
	t      *testing.T
	id     string
	nss    []string
	procs  []*exec.Cmd
	router string
	// rejectAsDrop loads `reject ...` as `drop`, for a lab that compares only whether a packet got through (the replay) on a kernel without
	// nft_reject_inet; set it after canReject says no.
	rejectAsDrop bool
}

func newLab(t *testing.T) *lab {
	t.Helper()
	needLab(t)
	l := &lab{t: t, id: fmt.Sprintf("dmzt%d", os.Getpid())}
	l.router = l.ns("router")
	t.Cleanup(l.close)
	l.mk(l.router)
	return l
}

func (l *lab) ns(name string) string { return l.id + "-" + name }

func (l *lab) mk(ns string) {
	l.t.Helper()
	l.run("ip", "netns", "add", ns)
	l.nss = append(l.nss, ns)
	l.run("ip", "-n", ns, "link", "set", "lo", "up")
}

func (l *lab) close() {
	for _, p := range l.procs {
		_ = p.Process.Kill()
		_ = p.Wait()
	}
	for _, ns := range l.nss {
		_ = exec.Command("ip", "netns", "del", ns).Run()
	}
}

func (l *lab) run(argv ...string) string {
	l.t.Helper()
	out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput()
	if err != nil {
		l.t.Fatalf("%s: %v\n%s", strings.Join(argv, " "), err, out)
	}
	return string(out)
}

func (l *lab) in(ns string, argv ...string) string {
	l.t.Helper()
	return l.run(append([]string{"ip", "netns", "exec", ns}, argv...)...)
}

// wire connects one segment to the router.
func (l *lab) wire(s seg) string {
	l.t.Helper()
	host := l.ns(s.name)
	l.mk(host)
	l.run("ip", "-n", l.router, "link", "add", s.rif, "type", "veth", "peer", "name", "eth0", "netns", host)
	l.run("ip", "-n", l.router, "addr", "add", s.raddr, "dev", s.rif)
	l.run("ip", "-n", l.router, "link", "set", s.rif, "up")
	for _, a := range s.addrs {
		l.run("ip", "-n", host, "addr", "add", a, "dev", "eth0")
	}
	l.run("ip", "-n", host, "link", "set", "eth0", "up")
	for _, a := range s.lo {
		l.run("ip", "-n", host, "addr", "add", a, "dev", "lo")
	}
	if s.via != "" {
		l.run("ip", "-n", host, "route", "add", "default", "via", s.via)
	}
	for _, r := range s.route {
		l.run(append([]string{"ip", "-n", host, "route", "add"}, strings.Fields(r)...)...)
	}
	return host
}

// loadExample renders the example and loads its main ruleset into the router namespace, with forwarding on.
func (l *lab) loadExample(path string) {
	l.t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		l.t.Fatal(err)
	}
	l.loadDoc(string(b), path)
}

// loadDoc is loadExample for a document given as text (what names it in an error).
func (l *lab) loadDoc(doc, what string) {
	l.t.Helper()
	path := what
	v, err := config.Parse([]byte(doc))
	if err != nil {
		l.t.Fatal(err)
	}
	m, err := model.Resolve(v)
	if err != nil {
		l.t.Fatal(err)
	}
	var rules string
	for _, f := range render.Render(m).Files {
		if f.Path == "/etc/dmz/nftables.nft" {
			rules = f.Content
		}
	}
	if rules == "" {
		l.t.Fatalf("%s renders no /etc/dmz/nftables.nft", path)
	}
	if l.rejectAsDrop {
		rules = regexp.MustCompile(`reject with (tcp reset|icmpx [a-z-]+)`).ReplaceAllString(rules, "drop")
	}
	file := filepath.Join(l.t.TempDir(), "nftables.nft")
	if err := os.WriteFile(file, []byte(rules), 0o600); err != nil {
		l.t.Fatal(err)
	}
	l.in(l.router, "sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward")
	l.in(l.router, "nft", "-f", file)
}

// helper starts the test binary as a probe or a server inside a namespace.
func (l *lab) helper(ns, mode string, args ...string) *exec.Cmd {
	cmd := exec.Command("ip", "netns", "exec", ns, os.Args[0])
	cmd.Env = append(os.Environ(), envHelper+"="+mode, envArgs+"="+strings.Join(args, " "), envInner+"=1")
	return cmd
}

// serve starts a TCP or UDP server on addr (host:port) in ns and waits until it listens. A client's connection is answered with what the server saw.
func (l *lab) serve(ns, proto, addr string) {
	l.t.Helper()
	cmd := l.helper(ns, "serve-"+proto, addr)
	out, err := cmd.StdoutPipe()
	if err != nil {
		l.t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.procs = append(l.procs, cmd)
	line, err := bufio.NewReader(out).ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "ready" {
		l.t.Fatalf("server %s %s in %s did not start: %q %v", proto, addr, ns, line, err)
	}
}

// probe runs a client from ns (bound to src) to dst; it returns what the server saw ("remote=<addr>") and an error when nothing came back in a second.
func (l *lab) probe(ns, proto, src, dst string) (string, error) {
	out, err := l.helper(ns, "dial-"+proto, src, dst).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("%s %s -> %s: %s", proto, src, dst, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

// probeFrom is probe over TCP from a fixed source port.
func (l *lab) probeFrom(ns, src string, sport int, dst string) (string, error) {
	out, err := l.helper(ns, "dial-tcp-sport", src, strconv.Itoa(sport), dst).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("tcp %s:%d -> %s: %s", src, sport, dst, strings.TrimSpace(string(out)))
	}
	return strings.TrimSpace(string(out)), nil
}

func (l *lab) ping(ns, src, dst string) error {
	out, err := l.helper(ns, "ping", src, dst).CombinedOutput()
	if err != nil {
		return fmt.Errorf("icmp %s -> %s: %s", src, dst, strings.TrimSpace(string(out)))
	}
	return nil
}

// helperMain is the probe and server side, run by the re-executed test binary inside a namespace.
func helperMain(mode string, a []string) int {
	fail := func(err error) int { fmt.Println(err); return 1 }
	const wait = time.Second
	switch mode {
	case "serve-tcp":
		ln, err := net.Listen("tcp", a[0])
		if err != nil {
			return fail(err)
		}
		fmt.Println("ready")
		for {
			c, err := ln.Accept()
			if err != nil {
				return fail(err)
			}
			fmt.Fprintf(c, "remote=%s\n", c.RemoteAddr().(*net.TCPAddr).IP)
			c.Close()
		}
	case "serve-udp":
		pc, err := net.ListenPacket("udp", a[0])
		if err != nil {
			return fail(err)
		}
		fmt.Println("ready")
		buf := make([]byte, 64)
		for {
			_, from, err := pc.ReadFrom(buf)
			if err != nil {
				return fail(err)
			}
			_, _ = pc.WriteTo([]byte("remote="+from.(*net.UDPAddr).IP.String()+"\n"), from)
		}
	case "dial-tcp":
		d := net.Dialer{Timeout: wait, LocalAddr: &net.TCPAddr{IP: net.ParseIP(a[0])}}
		c, err := d.Dial("tcp", a[1])
		if err != nil {
			return fail(err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(wait))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return fail(err)
		}
		fmt.Print(line)
		return 0
	case "dial-tcp-sport": // src, sport, dst: a TCP client from a fixed source port (R-FW-54 from_ports)
		d := net.Dialer{Timeout: wait, LocalAddr: &net.TCPAddr{IP: net.ParseIP(a[0]), Port: atoi(a[1])}}
		c, err := d.Dial("tcp", a[2])
		if err != nil {
			return fail(err)
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(wait))
		line, err := bufio.NewReader(c).ReadString('\n')
		if err != nil {
			return fail(err)
		}
		fmt.Print(line)
		return 0
	case "dial-udp":
		d := net.Dialer{Timeout: wait, LocalAddr: &net.UDPAddr{IP: net.ParseIP(a[0])}}
		c, err := d.Dial("udp", a[1])
		if err != nil {
			return fail(err)
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(wait))
		if _, err := c.Write([]byte("probe")); err != nil {
			return fail(err)
		}
		buf := make([]byte, 64)
		n, err := c.Read(buf)
		if err != nil {
			return fail(err)
		}
		fmt.Print(string(buf[:n]))
		return 0
	case "udp-from": // one datagram from src:sport to dst:dport (broadcast allowed); with "wait" the answer is awaited and printed (R-DHCP-15)
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(a[0]), Port: atoi(a[1])})
		if err != nil {
			return fail(err)
		}
		defer c.Close()
		// SO_BROADCAST, so a DISCOVER to 255.255.255.255 or the subnet broadcast can be sent. Through the raw conn, not c.File(): File puts the socket in
		// blocking mode and the read deadline below would never fire (R-NAT-8: a datagram that is dropped gets no answer).
		if rc, err := c.SyscallConn(); err == nil {
			_ = rc.Control(func(fd uintptr) { _ = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1) })
		}
		dst, err := net.ResolveUDPAddr("udp4", a[2])
		if err != nil {
			return fail(err)
		}
		if _, err := c.WriteTo([]byte("dhcp"), dst); err != nil {
			return fail(err)
		}
		if len(a) > 3 && a[3] == "wait" {
			_ = c.SetDeadline(time.Now().Add(wait))
			buf := make([]byte, 64)
			n, _, err := c.ReadFrom(buf)
			if err != nil {
				return fail(err)
			}
			fmt.Print(string(buf[:n]))
		}
		return 0
	case "mwan-probe": // R-MWAN-6: dev, mark (decimal), target
		mark, _ := strconv.ParseUint(a[1], 10, 32)
		ok, rtt, err := mwan.Probe(a[0], uint32(mark), netip.MustParseAddr(a[2]), 1, wait)
		if err != nil || !ok {
			return fail(fmt.Errorf("no answer from %s on %s: %v", a[2], a[0], err))
		}
		fmt.Printf("answered in %s\n", rtt.Round(time.Microsecond))
		return 0
	case "mwan-gw": // R-MWAN-6: the default gateway of a table, over netlink
		table, _ := strconv.Atoi(a[0])
		gw, ok := mwan.TableGateway(table)
		if !ok {
			return fail(fmt.Errorf("no default route in table %d", table))
		}
		fmt.Println(gw)
		return 0
	case "fire": // a file of "proto,src,dst,port" lines: each probe is sent once and not awaited (the replay counts it at the router, R-FW-59)
		b, err := os.ReadFile(a[0])
		if err != nil {
			return fail(err)
		}
		for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			f := strings.Split(line, ",")
			if len(f) != 4 {
				continue
			}
			switch f[0] {
			case "tcp":
				d := net.Dialer{Timeout: 30 * time.Millisecond, LocalAddr: &net.TCPAddr{IP: net.ParseIP(f[1])}}
				if c, err := d.Dial("tcp", net.JoinHostPort(f[2], f[3])); err == nil {
					c.Close()
				}
			case "udp":
				d := net.Dialer{LocalAddr: &net.UDPAddr{IP: net.ParseIP(f[1])}}
				if c, err := d.Dial("udp", net.JoinHostPort(f[2], f[3])); err == nil {
					_, _ = c.Write([]byte("probe"))
					c.Close()
				}
			case "icmp":
				_ = echo(f[1], f[2], 30*time.Millisecond)
				time.Sleep(110 * time.Millisecond) // under the per-source ICMP limit (10/s)
			}
		}
		time.Sleep(200 * time.Millisecond)
		return 0
	case "ping":
		if err := echo(a[0], a[1], wait); err != nil {
			return fail(err)
		}
		fmt.Println("reply")
		return 0
	}
	return fail(fmt.Errorf("unknown helper mode %q", mode))
}

func atoi(s string) int { n, _ := strconv.Atoi(s); return n }

// echo sends one ICMP echo request from src to dst and waits for the reply (a raw socket: the lab is root).
func echo(src, dst string, wait time.Duration) error {
	c, err := net.ListenPacket("ip4:icmp", src)
	if err != nil {
		return err
	}
	defer c.Close()
	id := os.Getpid() & 0xffff
	msg := []byte{8, 0, 0, 0, byte(id >> 8), byte(id), 0, 1, 'd', 'm', 'z', 'd'}
	var sum uint32
	for i := 0; i < len(msg); i += 2 {
		sum += uint32(msg[i])<<8 | uint32(msg[i+1])
	}
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	msg[2], msg[3] = byte(^sum>>8), byte(^sum)
	_ = c.SetDeadline(time.Now().Add(wait))
	if _, err := c.WriteTo(msg, &net.IPAddr{IP: net.ParseIP(dst)}); err != nil {
		return err
	}
	buf := make([]byte, 128)
	for {
		n, from, err := c.ReadFrom(buf)
		if err != nil {
			return err
		}
		if from.String() == dst && n >= 8 && buf[0] == 0 && int(buf[4])<<8|int(buf[5]) == id {
			return nil
		}
	}
}
