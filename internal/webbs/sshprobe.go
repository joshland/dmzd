// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"git.ashbyte.com/Firewallers/dmzd/internal/probe"
)

// Runner runs one external command (ssh, ssh-keyscan) and returns what it printed. Tests inject a fake (R-WEB-58).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) (stdout, stderr string, err error)
}

// ExecRunner is the real Runner.
type ExecRunner struct{}

// Run runs the command.
func (ExecRunner) Run(ctx context.Context, name string, args ...string) (string, string, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	err := cmd.Run()
	return o.String(), e.String(), err
}

// Conn says where a node is and how to log in: Key empty means the ssh agent. The login is always `probe` (R-SEC-44).
type Conn struct {
	Host string
	Port int
	Key  string // path of the private key file (never read by webbs: ssh reads it)
}

// ProbeLogin is the restricted login of the box (R-SEC-44).
const ProbeLogin = "probe"

var hostRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,252}$`)

// Validate refuses what could be taken for an ssh option or break the command line.
func (c Conn) Validate() error {
	if !hostRE.MatchString(c.Host) {
		return fmt.Errorf("host %q: give a host name or an IP address", c.Host)
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("port %d: give a port from 1 to 65535", c.Port)
	}
	if strings.ContainsAny(c.Key, "\n\r\x00") || strings.HasPrefix(c.Key, "-") {
		return errors.New("key file: give a path to a private key file")
	}
	return nil
}

// HostKey is a host key offered by a node, to be shown to the admin before it is trusted.
type HostKey struct {
	Type        string // ssh-ed25519, ...
	Blob        string // base64 of the key
	Fingerprint string // SHA256:... as ssh prints it
}

// KeyState is what the webbs known_hosts says about a node.
type KeyState int

// The states of a host key.
const (
	KeyUnknown KeyState = iota
	KeyKnown
	KeyChanged
)

// SSHProbe reads a node through its probe login. KnownHosts is webbs-private (default ~/.dmzd/known_hosts), never the user's own file.
type SSHProbe struct {
	Runner     Runner
	KnownHosts string
}

func (c Conn) knownName() string {
	if c.Port == 22 {
		return c.Host
	}
	return "[" + c.Host + "]:" + strconv.Itoa(c.Port)
}

// Scan fetches the node's host key with ssh-keyscan; it trusts nothing yet (R-WEB-58).
func (p *SSHProbe) Scan(ctx context.Context, c Conn) (HostKey, error) {
	if err := c.Validate(); err != nil {
		return HostKey{}, err
	}
	out, errs, err := p.Runner.Run(ctx, "ssh-keyscan", "-T", "10", "-t", "ed25519,ecdsa,rsa", "-p", strconv.Itoa(c.Port), c.Host)
	if err != nil && strings.TrimSpace(out) == "" {
		return HostKey{}, fmt.Errorf("could not reach %s port %d (ssh-keyscan: %s)", c.Host, c.Port, firstLine(errs+err.Error()))
	}
	sc := bufio.NewScanner(strings.NewReader(out))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 3 || strings.HasPrefix(f[0], "#") {
			continue
		}
		raw, derr := base64.StdEncoding.DecodeString(f[2])
		if derr != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		return HostKey{Type: f[1], Blob: f[2], Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:])}, nil
	}
	return HostKey{}, fmt.Errorf("%s port %d offered no host key", c.Host, c.Port)
}

// State compares a scanned key with the webbs known_hosts.
func (p *SSHProbe) State(c Conn, hk HostKey) KeyState {
	b, err := os.ReadFile(p.KnownHosts)
	if err != nil {
		return KeyUnknown
	}
	st := KeyUnknown
	for _, ln := range strings.Split(string(b), "\n") {
		f := strings.Fields(ln)
		if len(f) < 3 || f[0] != c.knownName() || f[1] != hk.Type {
			continue
		}
		if f[2] == hk.Blob {
			return KeyKnown
		}
		st = KeyChanged
	}
	return st
}

// Confirm writes the key the admin has seen and confirmed to the private known_hosts (mode 0600, folder 0700). A key that differs from the one
// on file is replaced only with replaceChanged, the admin's explicit second confirmation (R-WEB-58); nothing is ever written silently.
func (p *SSHProbe) Confirm(c Conn, hk HostKey, replaceChanged bool) error {
	switch p.State(c, hk) {
	case KeyKnown:
		return nil
	case KeyChanged:
		if !replaceChanged {
			return fmt.Errorf("the host key of %s changed since it was confirmed: confirm the new fingerprint %s explicitly, or stop if you did not expect it", c.Host, hk.Fingerprint)
		}
	}
	if err := os.MkdirAll(filepath.Dir(p.KnownHosts), 0o700); err != nil {
		return err
	}
	var keep []string
	if b, err := os.ReadFile(p.KnownHosts); err == nil {
		for _, ln := range strings.Split(strings.TrimRight(string(b), "\n"), "\n") {
			f := strings.Fields(ln)
			if ln == "" || (len(f) >= 2 && f[0] == c.knownName() && f[1] == hk.Type) {
				continue
			}
			keep = append(keep, ln)
		}
	}
	keep = append(keep, c.knownName()+" "+hk.Type+" "+hk.Blob)
	tmp := p.KnownHosts + ".tmp"
	if err := os.WriteFile(tmp, []byte(strings.Join(keep, "\n")+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.Chmod(tmp, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p.KnownHosts)
}

// EnableHint is what the console tells the admin when the box has no probe login.
const EnableHint = "the node has no probe login: on its console run `dmzctl probe enable --key FILE` (the public key of the workstation), then connect again"

// Probe runs the one command of the probe login and parses its answer. The key must have been confirmed before (StrictHostKeyChecking=yes).
func (p *SSHProbe) Probe(ctx context.Context, c Conn) (probe.Result, error) {
	var r probe.Result
	if err := c.Validate(); err != nil {
		return r, err
	}
	args := []string{"-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + p.KnownHosts, "-o", "ConnectTimeout=10", "-p", strconv.Itoa(c.Port)}
	if c.Key != "" {
		args = append(args, "-o", "IdentitiesOnly=yes", "-i", c.Key)
	}
	args = append(args, ProbeLogin+"@"+c.Host)
	out, errs, err := p.Runner.Run(ctx, "ssh", args...)
	if err != nil {
		switch {
		case strings.Contains(errs, "Permission denied"):
			return r, errors.New(EnableHint + " (ssh refused the login)")
		case strings.Contains(errs, "Host key verification failed"), strings.Contains(errs, "REMOTE HOST IDENTIFICATION"):
			return r, errors.New("the host key does not match the confirmed one: connect again and confirm the fingerprint")
		}
		return r, fmt.Errorf("ssh to %s failed: %s", c.Host, firstLine(errs+err.Error()))
	}
	return ParseProbe(out)
}

// ParseProbe parses the object of contract section 3 and refuses an unknown major version.
func ParseProbe(out string) (probe.Result, error) {
	var r probe.Result
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &r); err != nil {
		return r, fmt.Errorf("the node answered something that is not the probe object (%v): is it a dmzd node of this version?", err)
	}
	if r.V != probe.Version {
		return r, fmt.Errorf("the node speaks probe version %d, this dmzd-webbs reads version %d: update the older of the two", r.V, probe.Version)
	}
	return r, nil
}
