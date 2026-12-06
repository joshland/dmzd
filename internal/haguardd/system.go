// SPDX-License-Identifier: GPL-2.0-only

// Package haguardd is the daemon around internal/ha: the real System (files under DMZ_ROOT, ping, programs, Kea), the HTTP/1.0 sync channel
// (client and server), the control socket, signals and sd_notify (R-CLI-36, 11-shared-wan.md 11.3 and 11.10, R-SW-18, R-SW-22). The decisions are
// internal/ha's; nothing here decides anything.
package haguardd

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// ExecFunc runs a program with its output discarded; it returns the exit status, an error when it cannot run or times out.
type ExecFunc func(argv []string, timeout time.Duration) (int, error)

// System is the real ha.System. Logical paths get Root (paths.RP), except /sys, which the formula never prefixes.
type System struct {
	Exec   ExecFunc
	Stderr io.Writer
	Dial   func(network, addr string, timeout time.Duration) (net.Conn, error)
	Root   string // DMZ_ROOT, set by the entry point

	peer atomic.Value // "host:port" of the peer's sync server
}

var _ ha.System = (*System)(nil)

// NewSystem is the real system for the peer at host:port.
func NewSystem(peerHostPort string, stderr io.Writer) *System {
	s := &System{Exec: osExec, Stderr: stderr, Dial: net.DialTimeout}
	s.SetPeer(peerHostPort)
	return s
}

// SetPeer follows a reload that changed ha.peer or sync_port.
func (s *System) SetPeer(hostPort string) { s.peer.Store(hostPort) }

func osExec(argv []string, timeout time.Duration) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	err := exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &ee) && ctx.Err() == nil:
		return ee.ExitCode(), nil
	case ctx.Err() != nil:
		return 0, ctx.Err()
	}
	return 0, err
}

func (s *System) rpath(p string) string {
	if strings.HasPrefix(p, "/sys/") {
		return p
	}
	return paths.RP(s.Root, p)
}

// Ping is `ping -c 1 -W 1 [-I dev] addr` with a 3 s timeout.
func (s *System) Ping(addr, dev string) bool {
	argv := []string{"ping", "-c", "1", "-W", "1"}
	if dev != "" {
		argv = append(argv, "-I", dev)
	}
	rc, err := s.Exec(append(argv, addr), 3*time.Second)
	return err == nil && rc == 0
}

func (s *System) ReadFile(p string) ([]byte, error) { return os.ReadFile(s.rpath(p)) }

func (s *System) WriteAtomic(p string, data []byte, mode os.FileMode, ownerOf string) error {
	rp := s.rpath(p)
	tmp := rp + "." + strconv.Itoa(os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		os.Remove(tmp)
		return err
	}
	if ownerOf != "" {
		if fi, err := os.Stat(s.rpath(ownerOf)); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				_ = os.Chown(tmp, int(st.Uid), int(st.Gid)) // best effort, as the formula
			}
		}
	}
	if err := os.Rename(tmp, rp); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// WriteInPlace writes without truncating: keepalived's inotify never sees an empty file.
func (s *System) WriteInPlace(p string, data []byte) error {
	f, err := os.OpenFile(s.rpath(p), os.O_WRONLY|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	_, err = f.Write(data)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

func (s *System) Remove(p string) error {
	if err := os.Remove(s.rpath(p)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (s *System) MkdirAll(p string) error { return os.MkdirAll(s.rpath(p), 0o755) }

func (s *System) Exists(p string) bool { _, err := os.Stat(s.rpath(p)); return err == nil }

func (s *System) ModTime(p string) (float64, error) {
	fi, err := os.Stat(s.rpath(p))
	if err != nil {
		return 0, err
	}
	return float64(fi.ModTime().UnixNano()) / 1e9, nil
}

func (s *System) SetModTime(p string, t float64) error {
	tm := time.Unix(0, int64(t*1e9))
	return os.Chtimes(s.rpath(p), tm, tm)
}

// Which is true when an executable of that name is in PATH.
func (s *System) Which(name string) bool {
	pth := os.Getenv("PATH")
	if pth == "" {
		pth = "/usr/bin:/bin"
	}
	for _, d := range strings.Split(pth, ":") {
		if unix_x(filepath.Join(d, name)) {
			return true
		}
	}
	return false
}

func unix_x(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && !fi.IsDir() && fi.Mode()&0o111 != 0
}

func (s *System) Run(argv []string, timeout time.Duration) (int, error) { return s.Exec(argv, timeout) }

// FlockHeld reports whether a flock is held on p: /proc/locks names the file by device and inode ("1: FLOCK  ADVISORY  WRITE 812 00:1a:1234 0 EOF").
// It reads, it never locks, so an apply that tries the lock at that moment is never refused because of the guard (Q-HA-46, R-APPLY-54).
func (s *System) FlockHeld(p string) bool {
	var st syscall.Stat_t
	if err := syscall.Stat(s.rpath(p), &st); err != nil {
		return false
	}
	b, err := os.ReadFile("/proc/locks")
	if err != nil {
		return false
	}
	return flockListed(string(b), uint64(devMajor(st.Dev)), uint64(devMinor(st.Dev)), uint64(st.Ino))
}

// flockListed finds a FLOCK line of /proc/locks for the file with device maj:min (hex) and inode ino (decimal); a waiting lock ("->") does not count.
func flockListed(locks string, maj, min, ino uint64) bool {
	want := fmt.Sprintf("%02x:%02x:%d", maj, min, ino)
	for _, line := range strings.Split(locks, "\n") {
		f := strings.Fields(line)
		if len(f) < 6 || f[1] != "FLOCK" {
			continue
		}
		if f[5] == want {
			return true
		}
	}
	return false
}

func devMajor(dev uint64) uint32 { return uint32((dev>>8)&0xfff) | uint32((dev>>32)&^0xfff) }
func devMinor(dev uint64) uint32 { return uint32(dev&0xff) | uint32((dev>>12)&^0xff) }

// KeaState reads status-get from Kea's control socket (1 s timeout); ok is false when the state cannot be read.
func (s *System) KeaState() (string, bool) {
	c, err := net.DialTimeout("unix", s.rpath(paths.KeaSocket), time.Second)
	if err != nil {
		return "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(time.Second))
	if _, err := c.Write([]byte(`{"command": "status-get"}`)); err != nil {
		return "", false
	}
	var buf []byte
	tmp := make([]byte, 65536)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if json.Valid(buf) {
			break
		}
		if err != nil {
			return "", false
		}
	}
	var j struct {
		Arguments struct {
			HA []struct {
				Servers struct {
					Local struct {
						State any `json:"state"`
					} `json:"local"`
				} `json:"ha-servers"`
			} `json:"high-availability"`
		} `json:"arguments"`
	}
	if json.Unmarshal(buf, &j) != nil || len(j.Arguments.HA) == 0 {
		return "", false
	}
	st, ok := j.Arguments.HA[0].Servers.Local.State.(string)
	return st, ok
}

// Log writes one line to stderr (the journal) prefixed with `dmz-ha-guard: ` (11.10.8).
func (s *System) Log(msg string) {
	fmt.Fprintf(s.Stderr, "dmz-ha-guard: %s\n", msg)
}

// RoundTrip is the HTTP/1.0 client of the sync channel (11.10.1): one request per connection, the answer read to MaxBody.
func (s *System) RoundTrip(req ha.Request, timeout time.Duration) (ha.Reply, error) {
	hp, _ := s.peer.Load().(string)
	deadline := time.Now().Add(timeout)
	c, err := s.Dial("tcp", hp, timeout)
	if err != nil {
		return ha.Reply{}, err
	}
	defer c.Close()
	_ = c.SetDeadline(deadline)
	var b bytes.Buffer
	fmt.Fprintf(&b, "%s %s HTTP/1.0\r\nHost: %s\r\nX-Dmz-Sync: %s\r\nX-Dmz-Time: %s\r\nX-Dmz-Nonce: %s\r\nX-Dmz-From: %s\r\nX-Dmz-To: %s\r\nX-Dmz-Sig: %s\r\nConnection: close\r\n",
		req.Method, req.Path, hp, req.Version, req.Time, req.Nonce, req.From, req.To, req.Sig)
	if req.Method == "POST" {
		fmt.Fprintf(&b, "Content-Length: %d\r\n", len(req.Body))
	}
	b.WriteString("\r\n")
	if req.Method == "POST" {
		b.Write(req.Body)
	}
	if _, err := c.Write(b.Bytes()); err != nil {
		return ha.Reply{}, err
	}
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		return ha.Reply{}, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, ha.MaxBody))
	if err != nil {
		return ha.Reply{}, err
	}
	return ha.Reply{Status: resp.StatusCode, Time: resp.Header.Get("X-Dmz-Time"), From: resp.Header.Get("X-Dmz-From"), Sig: resp.Header.Get("X-Dmz-Sig"), Body: body}, nil
}
