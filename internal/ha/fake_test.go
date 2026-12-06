// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"io/fs"
	"os"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeClock is the injected clock: Sleep advances it.
type fakeClock struct {
	mu sync.Mutex
	t  float64
}

func (c *fakeClock) Now() float64 { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *fakeClock) Sleep(d time.Duration) { c.mu.Lock(); c.t += d.Seconds(); c.mu.Unlock() }

func (c *fakeClock) set(t float64) { c.mu.Lock(); c.t = t; c.mu.Unlock() }

type fakeFile struct {
	data  []byte
	mode  os.FileMode
	mtime float64
	ino   int
}

// fakeSys is an in-memory System.
type fakeSys struct {
	mu        sync.Mutex
	files     map[string]*fakeFile
	flocks    map[string]bool // FlockHeld: paths some process holds a flock on
	ino       int
	logs      []string
	pings     map[string]bool // "addr dev" -> answers
	peer      *Guard          // the peer's guard, the Transport
	peerDown  bool
	kea       string
	keaOK     bool
	which     bool
	runRC     int
	runs      [][]string
	failWrite map[string]bool
	owners    map[string]string
}

func newFakeSys() *fakeSys {
	return &fakeSys{files: map[string]*fakeFile{}, pings: map[string]bool{}, owners: map[string]string{}, failWrite: map[string]bool{}}
}

func (s *fakeSys) setFile(p, data string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.ino++
	s.files[p] = &fakeFile{data: []byte(data), mode: 0o644, ino: s.ino}
}

func (s *fakeSys) get(p string) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[p]
	if !ok {
		return "", false
	}
	return string(f.data), true
}

func (s *fakeSys) RoundTrip(req Request, _ time.Duration) (Reply, error) {
	if s.peer == nil || s.peerDown {
		return Reply{}, errors.New("connection refused")
	}
	return s.peer.HandleSync(req), nil
}

func (s *fakeSys) Ping(addr, dev string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pings[addr+" "+dev]
}

func (s *fakeSys) ReadFile(p string) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[p]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), f.data...), nil
}

func (s *fakeSys) WriteAtomic(p string, data []byte, mode os.FileMode, ownerOf string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failWrite[p] {
		return errors.New("read-only file system")
	}
	s.ino++
	s.files[p] = &fakeFile{data: append([]byte(nil), data...), mode: mode, ino: s.ino}
	s.owners[p] = ownerOf
	return nil
}

func (s *fakeSys) WriteInPlace(p string, data []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[p]
	if !ok {
		s.ino++
		f = &fakeFile{mode: 0o644, ino: s.ino}
		s.files[p] = f
	}
	f.data = append([]byte(nil), data...)
	return nil
}

func (s *fakeSys) Remove(p string) error { s.mu.Lock(); delete(s.files, p); s.mu.Unlock(); return nil }

func (s *fakeSys) MkdirAll(string) error { return nil }

func (s *fakeSys) Exists(p string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.files[p]
	return ok
}

func (s *fakeSys) ModTime(p string) (float64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, ok := s.files[p]
	if !ok {
		return 0, fs.ErrNotExist
	}
	return f.mtime, nil
}

func (s *fakeSys) SetModTime(p string, t float64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if f, ok := s.files[p]; ok {
		f.mtime = t
	}
	return nil
}

func (s *fakeSys) Which(string) bool { return s.which }

func (s *fakeSys) Run(argv []string, _ time.Duration) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.runs = append(s.runs, argv)
	return s.runRC, nil
}

func (s *fakeSys) KeaState() (string, bool) { return s.kea, s.keaOK }

func (s *fakeSys) FlockHeld(p string) bool { s.mu.Lock(); defer s.mu.Unlock(); return s.flocks[p] }

func (s *fakeSys) Log(msg string) { s.mu.Lock(); s.logs = append(s.logs, msg); s.mu.Unlock() }

func (s *fakeSys) logged() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.logs, "\n")
}

func (s *fakeSys) names() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n []string
	for k := range s.files {
		n = append(n, k)
	}
	sort.Strings(n)
	return n
}

type testGuard struct {
	guard *Guard
	sys   *fakeSys
	clock *fakeClock
	cfg   Config
}

func testConfig(role string) Config {
	return Config{Settings: settings(role), HAPeer: "10.254.0.2", HAAddr: "10.254.0.1", PeerLAN: "10.10.0.3", Witness: "10.10.0.5", LANName: "lan0",
		WANName: "wan0", SyncPort: 7307}
}

var testKey = []byte("k0123456789012345678901234567890123456789")

func newTestGuard(t *testing.T, role string, mod ...func(*Config)) *testGuard {
	t.Helper()
	tg := &testGuard{sys: newFakeSys(), clock: &fakeClock{t: 1_000_000}, cfg: testConfig(role)}
	for _, f := range mod {
		f(&tg.cfg)
	}
	tg.guard = NewGuard(tg.cfg, testKey, tg.clock, tg.sys)
	tg.guard.Spawn = func(f func()) { f() }
	tg.guard.SetLocal(gmt)
	return tg
}
