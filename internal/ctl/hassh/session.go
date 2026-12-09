// SPDX-License-Identifier: GPL-2.0-only

// Package hassh is the admin's ssh session from one node of a pair to the other (R-CLI-76, docs/contracts/ha-add.md section 2): the host key confirmed by
// the admin and pinned, ssh run as the admin (not root) so their keys, agent or password work, one multiplexed master connection per address, and sudo
// fed through `sudo -S` when it needs a password. `dmzctl ha add` and `dmzctl ha peer setup` use it.
package hassh

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/apply"
	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/secret"
)

// Remote is the session with the other box. Tests replace it with a fake.
type Remote interface {
	// Run runs a shell command line on the remote as the login; with sudo it runs as root. stdin is fed to the command.
	Run(ctx context.Context, cmdline string, stdin []byte, sudo bool) (stdout, stderr string, err error)
	// Dest is the address the session currently uses.
	Dest() string
	// Close ends the session (the multiplexed master connections).
	Close()
}

// Session is the real session: the admin's own ssh, run as the admin (not root) so their keys, agent and password work, multiplexed over one master
// connection per address, with the host key pinned to the one the admin confirmed.
type Session struct {
	user, login string // the local account that runs ssh ($SUDO_USER, or "" for the current one); the remote login
	dest        string
	dir         string // private directory: known_hosts and the control sockets
	knownHosts  string
	hostKey     string // "ssh-ed25519 AAAA..." as pinned
	sudoMode    string // "root", "nopasswd" or "password"
	sudoPass    []byte
	identity    string   // ssh -i FILE ("" = the login's own keys and agent)
	masters     []string // control sockets opened
	out         io.Writer
}

// ShellQuote quotes s for a POSIX shell.
func ShellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sshArgs is the ssh command line for one multiplexed command (or the master when master is true).
func (r *Session) sshArgs(dest string, master bool) []string {
	sock := filepath.Join(r.dir, "m-"+strings.NewReplacer(":", "_", "/", "_").Replace(dest))
	a := []string{"ssh", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + r.knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=6",
		"-o", "ControlPath=" + sock}
	if r.identity != "" {
		a = append(a, "-i", r.identity)
	}
	if master {
		a = append(a, "-o", "ControlMaster=yes", "-o", "ControlPersist=3600", "-N", "-f")
	} else {
		a = append(a, "-o", "ControlMaster=no", "-o", "BatchMode=yes")
	}
	return append(a, r.login+"@"+dest)
}

// asUser wraps argv so it runs as the admin's account when dmzctl runs under sudo.
func (r *Session) asUser(argv []string) []string {
	if r.user == "" {
		return argv
	}
	return append([]string{"runuser", "-u", r.user, "--"}, argv...)
}

// OpenMaster authenticates once to dest (password or key prompts go to the admin's terminal) and keeps the connection for every later command.
func (r *Session) OpenMaster(ctx context.Context, dest string) error {
	argv := r.asUser(r.sshArgs(dest, true))
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, nil, os.Stderr // nil stdout: the backgrounded master keeps no pipe of ours open
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("ssh to %s@%s failed: %v", r.login, dest, err)
	}
	r.masters = append(r.masters, dest)
	r.dest = dest
	return nil
}

func (r *Session) Dest() string { return r.dest }

// Login is the remote login.
func (r *Session) Login() string { return r.login }

// SetSudo sets how the login becomes root: "root", "nopasswd" or "password" (with the password, kept in memory only and wiped at Close).
func (r *Session) SetSudo(mode string, pass []byte) { r.sudoMode, r.sudoPass = mode, pass }

// wrap turns a command line into what the login runs: as is, or under sudo (-n when no password is needed, -S with the password on stdin otherwise).
func (r *Session) wrap(cmdline string, stdin []byte, sudo bool) (string, []byte) {
	if !sudo || r.sudoMode == "root" {
		return "sh -c " + ShellQuote(cmdline), stdin
	}
	if r.sudoMode == "nopasswd" {
		return "sudo -n sh -c " + ShellQuote(cmdline), stdin
	}
	in := append(append([]byte{}, r.sudoPass...), '\n')
	return "sudo -S -p '' sh -c " + ShellQuote(cmdline), append(in, stdin...)
}

func (r *Session) Run(ctx context.Context, cmdline string, stdin []byte, sudo bool) (string, string, error) {
	line, in := r.wrap(cmdline, stdin, sudo)
	argv := r.asUser(append(r.sshArgs(r.dest, false), line))
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var o, e bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &o, &e
	err := cmd.Run()
	return o.String(), e.String(), err
}

func (r *Session) Close() {
	for _, d := range r.masters {
		argv := r.asUser(append(r.sshArgs(d, false)[:len(r.sshArgs(d, false))-1], "-O", "exit", r.login+"@"+d))
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = exec.CommandContext(ctx, argv[0], argv[1:]...).Run()
		cancel()
	}
	for i := range r.sudoPass {
		r.sudoPass[i] = 0
	}
	_ = os.RemoveAll(r.dir)
}

// PinHost writes the confirmed host key for each address the session may use (the box's first address and later its HA link address).
func (r *Session) PinHost(addrs ...string) error {
	var b strings.Builder
	for _, a := range addrs {
		fmt.Fprintf(&b, "%s %s\n", a, r.hostKey)
	}
	return os.WriteFile(r.knownHosts, []byte(b.String()), 0o644)
}

// ErrNoSudo is the refusal when the login can neither be root nor use sudo.
var ErrNoSudo = errors.New("the login can not use sudo on the second box")

// Options are what differs between the commands that open a session.
type Options struct {
	What      string              // how the other box is named in the question ("the second box")
	DirPrefix string              // the private directory's name prefix below /run ("dmz-ha-add-")
	Ask       func(q string) bool // the y/N question
}

// Open confirms the host key with the admin and opens the first master connection (R-CLI-76 step 1).
func Open(c *cli.Ctx, login, host string, o Options) (*Session, error) {
	scan := c.ExecRaw(20*time.Second, apply.Cmd{Argv: []string{"ssh-keyscan", "-T", "10", "-t", "ed25519", host}})
	if scan.Err != nil {
		return nil, fmt.Errorf("cannot reach ssh on %s: %v", host, scan.Err)
	}
	var key string
	for _, ln := range strings.Split(scan.Stdout, "\n") {
		if f := strings.Fields(ln); len(f) >= 3 && f[1] == "ssh-ed25519" {
			key = f[1] + " " + f[2]
			break
		}
	}
	if key == "" {
		return nil, fmt.Errorf("%s offered no ssh-ed25519 host key", host)
	}
	fp, err := Fingerprint(strings.Fields(key)[1])
	if err != nil {
		return nil, err
	}
	c.Printf("%s %s has the ssh host key\n  %s\n(on its console: ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub)\n", o.What, host, fp)
	if !o.Ask("Is that the box you mean?") {
		return nil, fmt.Errorf("the host key was not confirmed: nothing was done")
	}
	return OpenPinned(c, login, host, key, o.DirPrefix, "")
}

// Fingerprint is the OpenSSH SHA256 fingerprint of a base64 public key blob.
func Fingerprint(blobB64 string) (string, error) {
	blob, err := base64.StdEncoding.DecodeString(blobB64)
	if err != nil || len(blob) == 0 {
		return "", errors.New("not a public key")
	}
	h := sha256.Sum256(blob)
	return "SHA256:" + strings.TrimRight(base64.StdEncoding.EncodeToString(h[:]), "="), nil
}

// OpenPinned opens the session with a host key the caller has already confirmed ("ssh-ed25519 AAAA...": the admin's answer in Open, the pairing
// token's fingerprint in `bootstrap --join`). The login's password or key prompts go to the admin's terminal.
func OpenPinned(c *cli.Ctx, login, host, key, dirPrefix, identity string) (*Session, error) {
	dir, err := os.MkdirTemp(c.RP("/run"), dirPrefix)
	if err != nil {
		return nil, err
	}
	s := &Session{login: login, dest: host, dir: dir, knownHosts: filepath.Join(dir, "known_hosts"), hostKey: key, identity: identity, out: c.Stdout}
	if u := c.Env("SUDO_USER"); u != "" && u != "root" {
		s.user = u
		if uu, err := user.Lookup(u); err == nil {
			uid, _ := strconv.Atoi(uu.Uid)
			gid, _ := strconv.Atoi(uu.Gid)
			_ = os.Chown(dir, uid, gid)
			defer func() { _ = os.Chown(s.knownHosts, uid, gid) }()
		}
	}
	if err := s.PinHost(host); err != nil {
		s.Close()
		return nil, err
	}
	if s.user != "" {
		if uu, err := user.Lookup(s.user); err == nil {
			uid, _ := strconv.Atoi(uu.Uid)
			gid, _ := strconv.Atoi(uu.Gid)
			_ = os.Chown(s.knownHosts, uid, gid)
		}
	}
	c.Printf("connecting as %s@%s (your key, agent or password)\n", login, host)
	if err := s.OpenMaster(c.Ctx, host); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

// BecomeRoot finds how the login becomes root on the other box (it is root, sudo without a password, or sudo with the password asked once on the
// terminal and kept in memory only) and checks it. what names the box in the question ("the primary").
func (r *Session) BecomeRoot(c *cli.Ctx, what string) error {
	if o, _, err := r.Run(c.Ctx, "id -u", nil, false); err == nil && strings.TrimSpace(o) == "0" {
		r.SetSudo("root", nil)
	} else if _, _, err := r.Run(c.Ctx, "sudo -n true", nil, false); err == nil {
		r.SetSudo("nopasswd", nil)
	} else {
		tty, err := os.Open("/dev/tty")
		if err != nil {
			return fmt.Errorf("sudo on %s needs the password of %s and there is no terminal to ask on: %v", what, r.login, err)
		}
		defer tty.Close()
		fmt.Fprintf(c.Stderr, "sudo password of %s on %s (asked once, kept in memory only): ", r.login, what)
		pw, err := secret.ReadHidden(tty)
		fmt.Fprintln(c.Stderr)
		if err != nil {
			return err
		}
		r.SetSudo("password", []byte(pw))
	}
	if _, e, err := r.Run(c.Ctx, "true", nil, true); err != nil {
		return fmt.Errorf("%s cannot become root on %s: %v %s", r.login, what, err, strings.TrimSpace(e))
	}
	return nil
}
