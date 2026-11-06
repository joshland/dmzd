// SPDX-License-Identifier: GPL-2.0-only

package remote

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Client reaches the dmzd API of a host through `ssh host dmzd proxy` (Q-REMOTE-1). It runs the ssh binary: keys, agent, hardware tokens and known_hosts
// are the user's own. It never prompts (BatchMode) and never turns host key checking off.
type Client struct {
	Host     string // [user@]host[:port]
	Identity string // optional -i file (a path, never a secret)
	SSH      string // the ssh binary ("ssh")
	// Command builds the process; tests replace it.
	Command func(ctx context.Context, name string, args ...string) *exec.Cmd

	mu     sync.Mutex
	tr     *http.Transport
	stderr string
}

// ParseHost splits [user@]host[:port] (host may be a bracketed IPv6 literal) into the ssh destination and the port ("" for the default).
func ParseHost(s string) (dest, port string, err error) {
	s = strings.TrimSpace(s)
	user := ""
	if i := strings.LastIndexByte(s, '@'); i >= 0 {
		user, s = s[:i+1], s[i+1:]
	}
	host := s
	if strings.HasPrefix(s, "[") {
		j := strings.IndexByte(s, ']')
		if j < 0 {
			return "", "", errors.New("unterminated [ in the host")
		}
		host = s[1:j]
		if rest := s[j+1:]; rest != "" {
			if !strings.HasPrefix(rest, ":") {
				return "", "", errors.New("bad host")
			}
			port = rest[1:]
		}
	} else if i := strings.LastIndexByte(s, ':'); i >= 0 && strings.Count(s, ":") == 1 {
		host, port = s[:i], s[i+1:]
	}
	if host == "" || strings.HasPrefix(host, "-") || strings.HasPrefix(user, "-") || strings.ContainsAny(host+user, " \t\r\n") {
		return "", "", fmt.Errorf("bad host %q (want [user@]host[:port])", s)
	}
	for _, r := range port {
		if r < '0' || r > '9' {
			return "", "", fmt.Errorf("bad port in the host %q", s)
		}
	}
	return user + host, port, nil
}

// SSHArgs is the argument list of the ssh process, command included. Host key checking stays on and nothing is forwarded.
func (c *Client) SSHArgs() ([]string, error) {
	dest, port, err := ParseHost(c.Host)
	if err != nil {
		return nil, err
	}
	args := []string{"-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "ClearAllForwardings=yes", "-o", "ForwardAgent=no",
		"-o", "ForwardX11=no", "-o", "RequestTTY=no", "-o", "ServerAliveInterval=15"}
	if port != "" {
		args = append(args, "-p", port)
	}
	if c.Identity != "" {
		args = append(args, "-i", c.Identity, "-o", "IdentitiesOnly=yes")
	}
	// the scope and name are decided by the authorized_keys line; a forced command ignores these words
	name := os.Getenv("USER")
	if name == "" {
		name = "dmzctl"
	}
	return append(args, dest, "dmzd", "proxy", "--scope", "admin", "--name", name), nil
}

func (c *Client) lastStderr() string { c.mu.Lock(); defer c.mu.Unlock(); return c.stderr }

type tail struct {
	c   *Client
	buf bytes.Buffer
}

func (t *tail) Write(p []byte) (int, error) {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	if t.buf.Len() < 4096 {
		t.buf.Write(p)
		t.c.stderr = strings.TrimSpace(t.buf.String())
	}
	return len(p), nil
}

// Dial starts the ssh process and returns its stdio as a connection.
func (c *Client) Dial(ctx context.Context) (net.Conn, error) {
	args, err := c.SSHArgs()
	if err != nil {
		return nil, err
	}
	bin := c.SSH
	if bin == "" {
		bin = "ssh"
	}
	mk := c.Command
	if mk == nil {
		mk = exec.CommandContext
	}
	cmd := mk(ctx, bin, args...)
	cmd.Stderr = &tail{c: c}
	in, err := cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("cannot run %s: %w", bin, err)
	}
	return &sshConn{cmd: cmd, in: in, out: out}, nil
}

// sshConn is a net.Conn over a process's pipes.
type sshConn struct {
	cmd  *exec.Cmd
	in   io.WriteCloser
	out  io.Reader
	once sync.Once
}

func (s *sshConn) Read(p []byte) (int, error)  { return s.out.Read(p) }
func (s *sshConn) Write(p []byte) (int, error) { return s.in.Write(p) }
func (s *sshConn) Close() error {
	s.once.Do(func() {
		_ = s.in.Close()
		done := make(chan struct{})
		go func() { _ = s.cmd.Wait(); close(done) }()
		go func() {
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				_ = s.cmd.Process.Kill()
			}
		}()
	})
	return nil
}

type addr string

func (addr) Network() string                       { return "ssh" }
func (a addr) String() string                      { return string(a) }
func (s *sshConn) LocalAddr() net.Addr             { return addr("local") }
func (s *sshConn) RemoteAddr() net.Addr            { return addr("ssh") }
func (s *sshConn) SetDeadline(time.Time) error     { return nil }
func (s *sshConn) SetReadDeadline(time.Time) error { return nil }
func (s *sshConn) SetWriteDeadline(time.Time) error {
	return nil
}

// Transport is the http.RoundTripper over ssh. Requests go to http://dmzd/...; the host part is ignored.
func (c *Client) Transport() http.RoundTripper {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.tr == nil {
		c.tr = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) { return c.Dial(ctx) },
			DisableKeepAlives: true, MaxConnsPerHost: 1}
	}
	return errWrap{c}
}

// HTTP is an http.Client over the transport. Use base URL "http://dmzd".
func (c *Client) HTTP() *http.Client { return &http.Client{Transport: c.Transport()} }

// errWrap adds what ssh printed (host key refused, permission denied) to a transport error.
type errWrap struct{ c *Client }

func (e errWrap) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := e.c.tr.RoundTrip(r)
	if err != nil {
		if s := e.c.lastStderr(); s != "" {
			return nil, fmt.Errorf("ssh to %s failed: %w (ssh said: %s)", e.c.Host, err, s)
		}
		return nil, fmt.Errorf("ssh to %s failed: %w", e.c.Host, err)
	}
	return resp, nil
}
