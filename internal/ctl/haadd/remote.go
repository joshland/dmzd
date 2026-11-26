// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

var randRead = rand.Read

// Remote is the session with the second box (R-CLI-76, docs/contracts/ha-add.md section 2). Tests replace it with a fake.
type Remote interface {
	// Run runs a shell command line on the remote as the login; with sudo it runs as root. stdin is fed to the command.
	Run(ctx context.Context, cmdline string, stdin []byte, sudo bool) (stdout, stderr string, err error)
	// Dest is the address the session currently uses.
	Dest() string
	// Close ends the session (the multiplexed master connections).
	Close()
}

// sshRemote is the real session: the admin's own ssh, run as the admin (not root) so their keys, agent and password work, multiplexed over one master
// connection per address, with the host key pinned to the one the admin confirmed.
type sshRemote struct {
	user, login string // the local account that runs ssh ($SUDO_USER, or "" for the current one); the remote login
	dest        string
	dir         string // private directory: known_hosts and the control sockets
	knownHosts  string
	hostKey     string // "ssh-ed25519 AAAA..." as pinned
	sudoMode    string // "root", "nopasswd" or "password"
	sudoPass    []byte
	masters     []string // control sockets opened
	out         io.Writer
}

// shellQuote quotes s for a POSIX shell.
func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// sshArgs is the ssh command line for one multiplexed command (or the master when master is true).
func (r *sshRemote) sshArgs(dest string, master bool) []string {
	sock := filepath.Join(r.dir, "m-"+strings.NewReplacer(":", "_", "/", "_").Replace(dest))
	a := []string{"ssh", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + r.knownHosts, "-o", "GlobalKnownHostsFile=/dev/null",
		"-o", "HostKeyAlgorithms=ssh-ed25519", "-o", "ConnectTimeout=10", "-o", "ServerAliveInterval=5", "-o", "ServerAliveCountMax=6",
		"-o", "ControlPath=" + sock}
	if master {
		a = append(a, "-o", "ControlMaster=yes", "-o", "ControlPersist=3600", "-N", "-f")
	} else {
		a = append(a, "-o", "ControlMaster=no", "-o", "BatchMode=yes")
	}
	return append(a, r.login+"@"+dest)
}

// asUser wraps argv so it runs as the admin's account when dmzctl runs under sudo.
func (r *sshRemote) asUser(argv []string) []string {
	if r.user == "" {
		return argv
	}
	return append([]string{"runuser", "-u", r.user, "--"}, argv...)
}

// openMaster authenticates once to dest (password or key prompts go to the admin's terminal) and keeps the connection for every later command.
func (r *sshRemote) openMaster(ctx context.Context, dest string) error {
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

func (r *sshRemote) Dest() string { return r.dest }

// wrap turns a command line into what the login runs: as is, or under sudo (-n when no password is needed, -S with the password on stdin otherwise).
func (r *sshRemote) wrap(cmdline string, stdin []byte, sudo bool) (string, []byte) {
	if !sudo || r.sudoMode == "root" {
		return "sh -c " + shellQuote(cmdline), stdin
	}
	if r.sudoMode == "nopasswd" {
		return "sudo -n sh -c " + shellQuote(cmdline), stdin
	}
	in := append(append([]byte{}, r.sudoPass...), '\n')
	return "sudo -S -p '' sh -c " + shellQuote(cmdline), append(in, stdin...)
}

func (r *sshRemote) Run(ctx context.Context, cmdline string, stdin []byte, sudo bool) (string, string, error) {
	line, in := r.wrap(cmdline, stdin, sudo)
	argv := r.asUser(append(r.sshArgs(r.dest, false), line))
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	var o, e bytes.Buffer
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(in), &o, &e
	err := cmd.Run()
	return o.String(), e.String(), err
}

func (r *sshRemote) Close() {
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

// pinHost writes the confirmed host key for each address the session may use (the box's first address and later its HA link address).
func (r *sshRemote) pinHost(addrs ...string) error {
	var b strings.Builder
	for _, a := range addrs {
		fmt.Fprintf(&b, "%s %s\n", a, r.hostKey)
	}
	return os.WriteFile(r.knownHosts, []byte(b.String()), 0o644)
}

// errNoSudo is the refusal when the login can neither be root nor use sudo.
var errNoSudo = errors.New("the login can not use sudo on the second box")
