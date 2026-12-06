// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
)

const keyText = "0123456789abcdef0123456789abcdef-sync-key\n"

// fakeClock sleeps a millisecond for real and advances by the asked time, so the loop runs fast.
type fakeClock struct {
	mu sync.Mutex
	t  float64
}

func (c *fakeClock) Now() float64 { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) Sleep(d time.Duration) {
	time.Sleep(time.Millisecond)
	c.mu.Lock()
	c.t += d.Seconds()
	c.mu.Unlock()
}

type safeBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *safeBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// root builds a DMZ_ROOT with gateway.yml (an example, edited by sub) and the sync key.
func root(t *testing.T, example string, sub func(string) string) string {
	t.Helper()
	d, err := os.MkdirTemp("", "g")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(d) })
	b, err := os.ReadFile("../../reference/examples/" + example)
	if err != nil {
		t.Fatal(err)
	}
	text := string(b)
	if sub != nil {
		text = sub(text)
	}
	os.MkdirAll(filepath.Join(d, "etc/dmz/ha"), 0o755)
	os.WriteFile(filepath.Join(d, "etc/dmz/gateway.yml"), []byte(text), 0o644)
	os.WriteFile(filepath.Join(d, "etc/dmz/ha/sync.key"), []byte(keyText), 0o600)
	return d
}

func TestBuildConfig_RCLI36(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	m, err := LoadConfig(d, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg, keyFile, err := BuildConfig(m)
	if err != nil {
		t.Fatal(err)
	}
	want := ha.Config{
		Settings: ha.Settings{Role: "primary", Witness: true, Mode: "delay", Delay: 300, Max: 3, Period: 3600},
		HAPeer:   "192.168.255.2", HAAddr: "192.168.255.1", PeerLAN: "10.20.0.3", Witness: "10.20.0.5", LANName: m.Lan0().Name, WANName: m.Wan.Name,
		SyncPort: 7307, HasDHCP: cfg.HasDHCP, KeaNative: true, OverlayPeer: cfg.OverlayPeer, OverlayIface: "wgha0", // every pair is link-local (R-SW-44)
		Underlay: m.Ha.Shared.Underlay, LinkFitness: true, // R-HA-41: a shared-WAN pair counts its three links
	}
	if cfg != want || keyFile != "/etc/dmz/ha/sync.key" {
		t.Errorf("got %+v %q", cfg, keyFile)
	}
}

func TestRun_RCLI36_StartupErrors(t *testing.T) {
	cases := []struct {
		name, example string
		prep          func(d string)
		want          string
	}{
		{"not shared", "gateway-standalone.yml", nil, "dmz-ha-guard: ha is not configured\n"},
		{"vip pair without a key", "gateway-ha-vpn.yml", func(d string) { vipV2(d, false) },
			"dmz-ha-guard: ha.sync_key_file: required in every schema 2 HA pair (Q-HA-27; HMAC key of the guard's sync channel and of the pairing hello, an absolute path such as /etc/dmz/ha/sync.key, at least 32 bytes, mode 0600, the same on both nodes; not the VRRP secret)\n"},
		{"no key", "gateway-ha-shared-wan.yml", func(d string) { os.Remove(filepath.Join(d, "etc/dmz/ha/sync.key")) },
			"dmz-ha-guard: /etc/dmz/ha/sync.key is missing or shorter than 32 bytes\n"},
		{"short key", "gateway-ha-shared-wan.yml", func(d string) { os.WriteFile(filepath.Join(d, "etc/dmz/ha/sync.key"), []byte("short\n"), 0o600) },
			"dmz-ha-guard: /etc/dmz/ha/sync.key is missing or shorter than 32 bytes\n"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := root(t, c.example, nil)
			if c.prep != nil {
				c.prep(d)
			}
			var errs safeBuf
			if rc := Run(Options{Root: d, Stderr: &errs, Clock: &fakeClock{}}); rc != 1 || errs.String() != c.want {
				t.Errorf("rc %d %q", rc, errs.String())
			}
		})
	}
}

func guardOnLoopback(t *testing.T) (*ha.Guard, *System, net.Listener) {
	t.Helper()
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	m, _ := LoadConfig(d, "")
	cfg, _, _ := BuildConfig(m)
	sys := NewSystem("127.0.0.1:1", &safeBuf{})
	sys.Root = d
	sys.Exec = func([]string, time.Duration) (int, error) { return 1, nil }
	g := ha.NewGuard(cfg, []byte(strings.TrimSpace(keyText)), &fakeClock{t: float64(time.Now().Unix())}, sys)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := serveSync(ln, g)
	t.Cleanup(srv.close)
	sys.SetPeer(ln.Addr().String())
	return g, sys, ln
}

func TestSyncChannel_RSW18_LoopbackRoundTrip(t *testing.T) {
	g, sys, ln := guardOnLoopback(t)
	key := []byte(strings.TrimSpace(keyText))
	clock := func() float64 { return float64(time.Now().Unix()) }
	st, body, err := ha.PeerCall(key, "secondary", sys, "GET", "/state", nil, time.Second, clock)
	if err != nil || st != 200 || !json.Valid(body) {
		t.Fatalf("state: %d %q %v", st, body, err)
	}
	if st, body, err = ha.PeerCall(key, "secondary", sys, "GET", "/nothing", nil, time.Second, clock); err != nil || st != 404 {
		t.Fatalf("unknown: %d %q %v", st, body, err)
	}
	if st, _, err = ha.PeerCall(key, "secondary", sys, "GET", "/lease", nil, time.Second, clock); err != nil || st != 404 {
		t.Fatalf("lease: %d %v", st, err)
	}
	if _, _, err = ha.PeerCall([]byte("another key of at least 32 bytes!!!"), "secondary", sys, "GET", "/state", nil, time.Second, clock); err == nil {
		t.Error("a wrong key must fail (the answer is signed with the server's key)")
	}
	// raw: an unsigned request is a 403 over HTTP/1.0 with a body
	c, _ := net.Dial("tcp", ln.Addr().String())
	defer c.Close()
	c.Write([]byte("GET /state HTTP/1.0\r\n\r\n"))
	line, _ := bufio.NewReader(c).ReadString('\n')
	if line != "HTTP/1.0 403 Forbidden\r\n" {
		t.Errorf("status line %q", line)
	}
	// too large: refused from Content-Length without reading
	c2, _ := net.Dial("tcp", ln.Addr().String())
	defer c2.Close()
	c2.Write([]byte("POST /release HTTP/1.0\r\nContent-Length: 999999\r\n\r\n"))
	line, _ = bufio.NewReader(c2).ReadString('\n')
	if line != "HTTP/1.0 413 Request Entity Too Large\r\n" {
		t.Errorf("status line %q", line)
	}
	_ = g
}

func control(t *testing.T, path, req string) string {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	c.Write([]byte(req))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestControlSocket_11_10_2(t *testing.T) {
	g, sys, _ := guardOnLoopback(t)
	p := filepath.Join(sys.Root, "c.sock")
	cs, err := listenControl(p, g)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.close()
	if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode())
	}
	if got := control(t, p, `{"cmd": "frobnicate"}`+"\n"); got != `{"ok": false, "message": "unknown command"}`+"\n" {
		t.Errorf("unknown: %q", got)
	}
	var st struct {
		Ok     bool           `json:"ok"`
		Status map[string]any `json:"status"`
	}
	if err := json.Unmarshal([]byte(control(t, p, `{"cmd": "status"}`+"\n")), &st); err != nil || !st.Ok || st.Status["role"] != "primary" {
		t.Errorf("status %+v %v", st, err)
	}
	var bad struct {
		Ok      bool   `json:"ok"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal([]byte(control(t, p, "{not json\n")), &bad); err != nil || bad.Ok || bad.Message == "" {
		t.Errorf("malformed %+v %v", bad, err)
	}
	if got := control(t, p, `{"cmd": "takeback", "reset": true}`+"\n"); !strings.Contains(got, `"ok": true`) {
		t.Errorf("reset %q", got)
	}
}

func TestRun_RCLI36_SignalsReadyAndRebind(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	var mu sync.Mutex
	var binds []string
	var lns []net.Listener
	notified := make(chan string, 4)
	sigs := make(chan os.Signal, 4)
	var errs safeBuf
	failBind := true
	var pings []string
	opts := Options{
		Root:  d,
		Clock: &fakeClock{t: float64(time.Now().Unix())}, Signals: sigs, Stderr: &errs,
		Exec: func(argv []string, _ time.Duration) (int, error) {
			mu.Lock()
			pings = append(pings, strings.Join(argv, " "))
			mu.Unlock()
			return 1, nil
		},
		Listen: func(addr string) (net.Listener, error) {
			mu.Lock()
			defer mu.Unlock()
			binds = append(binds, addr)
			if failBind { // the HA address is not there yet
				return nil, &net.OpError{Op: "listen", Err: syscall.EADDRNOTAVAIL}
			}
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			lns = append(lns, ln)
			return ln, err
		},
		Notify: func(m string) { notified <- m },
	}
	done := make(chan int, 1)
	go func() { done <- Run(opts) }()

	select {
	case m := <-notified:
		if m != "READY=1" {
			t.Fatalf("notify %q", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no READY=1")
	}
	if b, _ := os.ReadFile(filepath.Join(d, "run/dmz/ha.hold")); string(b) != "1\n" {
		t.Errorf("hold %q", b)
	}
	sock := filepath.Join(d, "run/dmz/ha-guard.sock")
	if got := control(t, sock, `{"cmd": "status"}`+"\n"); !strings.Contains(got, `"ok": true`) {
		t.Errorf("status %q", got)
	}
	waitFor(t, "the listener is retried", func() bool { mu.Lock(); defer mu.Unlock(); return len(binds) >= 3 })
	mu.Lock()
	failBind = false
	if binds[0] != "192.168.255.1:7307" {
		t.Errorf("bind %q", binds[0])
	}
	mu.Unlock()
	waitFor(t, "the listener is bound", func() bool { mu.Lock(); defer mu.Unlock(); return len(lns) == 1 })

	// SIGHUP with a changed sync port: a new listener on the new address; the old one is closed
	cfgPath := filepath.Join(d, "etc/dmz/gateway.yml")
	b, _ := os.ReadFile(cfgPath)
	os.WriteFile(cfgPath, bytes.ReplaceAll(b, []byte("sync_port: 7307"), []byte("sync_port: 7400")), 0o644)
	sigs <- syscall.SIGHUP
	waitFor(t, "the rebind", func() bool { mu.Lock(); defer mu.Unlock(); return len(lns) == 2 })
	mu.Lock()
	if binds[len(binds)-1] != "192.168.255.1:7400" {
		t.Errorf("rebind %q", binds[len(binds)-1])
	}
	if _, err := lns[0].Accept(); err == nil {
		t.Error("the old listener must be closed")
	}
	mu.Unlock()
	if !strings.Contains(errs.String(), "dmz-ha-guard: reloaded: sync listener rebound") {
		t.Errorf("log %q", errs.String())
	}

	// SIGHUP with a short key: refused, running settings stay
	os.WriteFile(filepath.Join(d, "etc/dmz/ha/sync.key"), []byte("tiny"), 0o600)
	sigs <- syscall.SIGHUP
	waitFor(t, "the refusal", func() bool {
		return strings.Contains(errs.String(), "dmz-ha-guard: reload refused, /etc/dmz/ha/sync.key is missing or shorter than 32 bytes")
	})
	// SIGHUP with a config that no longer has ha.wan.shared
	os.WriteFile(cfgPath, bytes.ReplaceAll(b, []byte("shared: true"), []byte("shared: false")), 0o644)
	sigs <- syscall.SIGHUP
	waitFor(t, "the refusal 2", func() bool {
		return strings.Count(errs.String(), "dmz-ha-guard: reload refused, ") >= 2
	})

	sigs <- syscall.SIGTERM
	select {
	case rc := <-done:
		if rc != 0 {
			t.Errorf("rc %d", rc)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no exit on SIGTERM")
	}
	mu.Lock()
	defer mu.Unlock()
	if len(pings) == 0 || !strings.HasPrefix(pings[0], "ping -c 1 -W 1 ") {
		t.Errorf("pings %q", pings)
	}
}

func waitFor(t *testing.T, what string, f func() bool) {
	t.Helper()
	for i := 0; i < 1500; i++ { // 15 s: the guard works in whole ticks of real time, and a loaded -race runner stretches them (CI 1268)
		if f() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timeout: %s", what)
}

func TestSystem_Files(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	s := NewSystem("x:1", &safeBuf{})
	s.Root = d
	os.MkdirAll(filepath.Join(d, "run/dmz"), 0o755)
	if err := s.WriteInPlace("/run/dmz/ha.hold", []byte("1\n")); err != nil {
		t.Fatal(err)
	}
	ino := func() uint64 {
		fi, _ := os.Stat(filepath.Join(d, "run/dmz/ha.hold"))
		return fi.Sys().(*syscall.Stat_t).Ino
	}
	i1 := ino()
	s.WriteInPlace("/run/dmz/ha.hold", []byte("0\n"))
	if b, _ := s.ReadFile("/run/dmz/ha.hold"); string(b) != "0\n" || ino() != i1 {
		t.Errorf("in place: %q", b)
	}
	if err := s.WriteAtomic("/run/dmz/ha.guard", []byte("{}"), 0o644, ""); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(d, "run/dmz/ha.guard")); fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %v", fi.Mode())
	}
	if m, err := s.ModTime("/run/dmz/ha.guard"); err != nil || m == 0 {
		t.Error(err)
	}
	if err := s.SetModTime("/run/dmz/ha.guard", 1700000000.5); err != nil {
		t.Fatal(err)
	}
	if m, _ := s.ModTime("/run/dmz/ha.guard"); m != 1700000000.5 {
		t.Errorf("mtime %v", m)
	}
	if err := s.Remove("/run/dmz/missing"); err != nil {
		t.Error(err)
	}
	if _, ok := s.KeaState(); ok {
		t.Error("no Kea socket")
	}
	if !s.Exists("/sys/class/net/lo") {
		t.Error("/sys is not prefixed")
	}
}

func TestSystem_KeaState(t *testing.T) {
	d := root(t, "gateway-ha-shared-wan.yml", nil)
	p := filepath.Join(d, "run/kea/kea4-ctrl-socket")
	os.MkdirAll(filepath.Dir(p), 0o755)
	ln, err := net.Listen("unix", p)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, _ := ln.Accept()
		buf := make([]byte, 100)
		c.Read(buf)
		c.Write([]byte(`{"result":0,"arguments":{"high-availability":[{"ha-servers":{"local":{"state":"hot-standby","role":"primary"}}}]}}`))
		c.Close()
	}()
	if st, ok := sysAt(d).KeaState(); !ok || st != "hot-standby" {
		t.Errorf("%q %v", st, ok)
	}
}

// TestSyncChannel_RSEC36_ConnectionCap: with every slot taken by a silent connection, the next connection is closed unread; a freed slot serves again.
func TestSyncChannel_RSEC36_ConnectionCap(t *testing.T) {
	old := MaxSyncConns
	MaxSyncConns = 2
	t.Cleanup(func() { MaxSyncConns = old })
	_, _, ln := guardOnLoopback(t)
	var held []net.Conn
	for i := 0; i < 2; i++ {
		c, err := net.Dial("tcp", ln.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		held = append(held, c) // sends nothing: the server waits for a request line
		defer c.Close()
	}
	time.Sleep(100 * time.Millisecond) // the server has accepted both
	c3, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	_ = c3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := bufio.NewReader(c3).ReadByte(); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the third connection was served or kept open: %v", err)
	}
	held[0].Close()
	time.Sleep(100 * time.Millisecond)
	c4, _ := net.Dial("tcp", ln.Addr().String())
	defer c4.Close()
	c4.Write([]byte("GET /state HTTP/1.0\r\n\r\n"))
	_ = c4.SetReadDeadline(time.Now().Add(2 * time.Second))
	if line, _ := bufio.NewReader(c4).ReadString('\n'); !strings.HasPrefix(line, "HTTP/1.0 403") {
		t.Errorf("a freed slot did not serve: %q", line)
	}
}

func sysAt(root string) *System {
	s := NewSystem("x:1", &safeBuf{})
	s.Root = root
	return s
}
