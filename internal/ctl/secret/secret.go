// SPDX-License-Identifier: GPL-2.0-only

// Package secret is `dmzctl secret generate | set | check` (R-AI-4, Q-AI-1 rule 4): it creates and inspects the secret
// files a config names (`*_file` keys) without the caller ever seeing the content. Nothing here prints a value.
package secret

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/ctl/ctlnet"
	"git.ashbyte.com/Firewallers/dmzd/internal/ha/sealflag"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
)

func init() {
	cli.Register(Spec())
	cli.Register(&cli.Spec{Name: "secrets", Root: cli.RootYes, Help: "secret files: migrate (the package runs it at install and upgrade)", Desc: migrateDesc, Subs: []*cli.Spec{migrateSpec()}})
}

const migrateDesc = "dmzctl secret migrate [-c FILE]: R-SEC-41. Moves the secret files of the old flat layout (/etc/dmz/ha.secret, ha-sync.key, he.secret, admin/peer.token, " +
	"ospf.<name>.key) into /etc/dmz/ha, /he, /peer and /ospf (mode 0700, /etc/dmz/ha 0750 group systemd-network; the file keeps its mode and owner) and rewrites the paths in the config, changing nothing else. " +
	"Idempotent. The package scriptlets run it at install and upgrade. Exit 1 when something is left for you (a conflict, a path that is not one of the old names)."

func migrateSpec() *cli.Spec {
	return &cli.Spec{Name: "migrate", Help: "move the old flat secret files into the per-kind directories and rewrite the config paths", Desc: migrateDesc, Run: runMigrate}
}

const maxValue = 4096

// Spec is the `secret` command group.
func Spec() *cli.Spec {
	return &cli.Spec{
		Name: "secret", Root: cli.RootYes, Help: "secret files: generate, set, check (never shows content)",
		Desc: "dmzctl secret generate | set | check | migrate: the secret files a config names (*_file keys), made and inspected without content on screen.\n\n" +
			"  dmzctl secret generate PATH [--kind hex|wg|token] [--bytes N] [--force]   random material, mode 0600, prints only the path\n" +
			"  dmzctl secret set PATH [--force]                                           a value typed on a terminal, no echo, twice; refuses an existing file without --force\n" +
			"  dmzctl secret check [FILE] [--json]                                       which secret files the config needs, and their state\n" +
			"  dmzctl secret migrate [-c FILE]                                            R-SEC-41: move the old flat files into the per-kind directories, rewrite the config (also: dmzctl secrets migrate)\n",
		Subs: []*cli.Spec{
			{Name: "generate", Root: cli.RootNone, Help: "write random material to a new 0600 file",
				Args: []*cli.Arg{{Name: "path", N: cli.One, Help: "the file to create"}},
				Flags: []*cli.Flag{
					{Names: []string{"--kind"}, Dest: "kind", Kind: cli.String, Default: "hex", Choices: []string{"hex", "wg", "token"}, Help: "the format: hex, wg (WireGuard private key) or token (URL-safe base64)"},
					{Names: []string{"--bytes"}, Dest: "bytes", Kind: cli.Int, Help: "random bytes (default 32; a wg key is always 32)"},
					{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "replace an existing file"},
				},
				Run: runGenerate},
			{Name: "set", Root: cli.RootNone, Help: "store a value typed on a terminal (refused without one)",
				Args:  []*cli.Arg{{Name: "path", N: cli.One, Help: "the file to write"}},
				Flags: []*cli.Flag{{Names: []string{"--force"}, Dest: "force", Kind: cli.Bool, Help: "replace an existing file"}},
				Run:   runSet},
			{Name: "check", Root: cli.RootConfig, Help: "list the secret files the config needs, with their state",
				Args:  []*cli.Arg{{Name: "file", N: cli.Optional, Help: "the config to read (default: the configured one)"}},
				Flags: []*cli.Flag{{Names: []string{"--json"}, Dest: "json", Kind: cli.Bool, Help: "print a JSON array instead of lines"}},
				Run:   runCheck},
			migrateSpec(),
		},
	}
}

// IsTerminal reports whether f is a terminal; tests replace it.
var IsTerminal = isTerminal

// ReadHidden reads one line from the terminal f without echo; tests replace it.
var ReadHidden = readHidden

func isTerminal(f *os.File) bool {
	var t syscall.Termios
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), syscall.TCGETS, uintptr(unsafe.Pointer(&t)))
	return e == 0
}

func tcget(fd uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

func tcset(fd uintptr, t *syscall.Termios) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(t))); e != 0 {
		return e
	}
	return nil
}

// readHidden turns echo off on f, reads a line byte by byte (so nothing past the newline is consumed), and restores the
// terminal. The value is never returned to a caller other than the one that writes it.
func readHidden(f *os.File) (string, error) {
	fd := f.Fd()
	var old syscall.Termios
	if err := tcget(fd, &old); err != nil {
		return "", err
	}
	noEcho := old
	noEcho.Lflag &^= syscall.ECHO | syscall.ECHONL
	if err := tcset(fd, &noEcho); err != nil {
		return "", err
	}
	defer func() { _ = tcset(fd, &old) }()
	var sb strings.Builder
	buf := make([]byte, 1)
	for sb.Len() <= maxValue {
		n, err := f.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				return sb.String(), nil
			}
			sb.WriteByte(buf[0])
		}
		if err != nil {
			if err == io.EOF {
				return sb.String(), nil
			}
			return "", err
		}
	}
	return "", fmt.Errorf("the value is longer than %d bytes", maxValue)
}

// sealRefusal is the refusal of R-HA-53 when this node's seal is on and path is one of the pair's secret files (ha.auth_pass_file, ha.sync_key_file); nil
// otherwise, and nil when the configuration cannot be read (the seal guards the pair's files, which only a readable pair configuration names).
func sealRefusal(c *cli.Ctx, a *cli.Args, path, what string) error {
	if !sealflag.On(c.RP(paths.HASealFile)) {
		return nil
	}
	m, err := ctlnet.LoadModelAt(c.ConfigPath(a))
	if err != nil || m.Ha == nil {
		return nil
	}
	for _, f := range []string{m.Ha.SecretFile, m.Ha.SyncKeyFile} {
		if f != "" && (filepath.Clean(path) == filepath.Clean(f) || filepath.Clean(path) == filepath.Clean(c.RP(f))) {
			return sealflag.Refuse(c.RP(paths.HASealFile), what+" on "+path+", a file the pair uses")
		}
	}
	return nil
}

func runGenerate(c *cli.Ctx, a *cli.Args) int {
	path := a.Str("path")
	if err := sealRefusal(c, a, path, "secret generate"); err != nil {
		return c.Fail(err)
	}
	kind := a.Str("kind")
	n := 32
	vrrp := isVRRPSecret(c, a, path)
	if vrrp && !a.Has("bytes") {
		n = 4 // report-176: the VRRP password is at most 8 characters (keepalived's PASS limit): 4 bytes of hex, 6 of a token
		if kind == "token" {
			n = 6
		}
	}
	if a.Has("bytes") {
		n = a.Int("bytes")
	}
	content, bytes, err := generate(kind, n, a.Has("bytes"))
	if err != nil {
		return c.Fail(err)
	}
	if vrrp && len(strings.TrimSuffix(string(content), "\n")) > 8 {
		return c.Failf("%s is the pair's VRRP password, which is at most 8 characters (keepalived's limit); --bytes %d gives %d: leave --bytes out (it then makes 8)", path, n, len(strings.TrimSuffix(string(content), "\n")))
	}
	if err := writeFile(path, content, !a.Bool("force")); err != nil {
		return c.Fail(err)
	}
	c.Printf("created %s (0600, %d bytes)\n", path, bytes)
	return 0
}

// isVRRPSecret is whether path is the pair's VRRP password file: the configuration's ha.auth_pass_file, or a file named vrrp.secret (the
// default the migrator and ha convert write) when the configuration cannot be read yet (report-176).
func isVRRPSecret(c *cli.Ctx, a *cli.Args, path string) bool {
	if filepath.Base(path) == "vrrp.secret" {
		return true
	}
	m, err := ctlnet.LoadModelAt(c.ConfigPath(a))
	if err != nil || m.Ha == nil || m.Ha.SecretFile == "" {
		return false
	}
	f := m.Ha.SecretFile
	return filepath.Clean(path) == filepath.Clean(f) || filepath.Clean(path) == filepath.Clean(c.RP(f))
}

// generate returns the file content (the encoded value and a newline) and the number of random bytes.
func generate(kind string, n int, explicit bool) ([]byte, int, error) {
	if kind == "wg" {
		if explicit && n != 32 {
			return nil, 0, cli.Errorf("--bytes does not apply to --kind wg (a WireGuard key is 32 bytes)")
		}
		n = 32
	}
	if n < 1 || n > 1024 {
		return nil, 0, cli.Errorf("--bytes must be 1 to 1024")
	}
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, 0, cli.Errorf("random source: %v", err)
	}
	var s string
	switch kind {
	case "hex":
		s = hex.EncodeToString(b)
	case "token":
		s = base64.RawURLEncoding.EncodeToString(b)
	case "wg":
		// curve25519 clamping (RFC 7748 section 5), the form `wg genkey` writes.
		b[0] &= 248
		b[31] &= 127
		b[31] |= 64
		s = base64.StdEncoding.EncodeToString(b)
	default:
		return nil, 0, cli.Errorf("unknown --kind %q", kind)
	}
	return []byte(s + "\n"), n, nil
}

func runSet(c *cli.Ctx, a *cli.Args) int {
	path := a.Str("path")
	if err := sealRefusal(c, a, path, "secret set"); err != nil {
		return c.Fail(err)
	}
	if code := needTerminal(c, "dmzctl secret set "+path); code != 0 {
		return code
	}
	if _, err := os.Lstat(path); err == nil && !a.Bool("force") {
		return c.Failf("%s exists; nothing written (--force replaces it)", path)
	}
	first, code := PromptValue(c, "dmzctl secret set "+path)
	if code != 0 {
		return code
	}
	content := []byte(first + "\n")
	if err := writeFile(path, content, false); err != nil {
		return c.Fail(err)
	}
	c.Printf("set %s (0600, %d bytes)\n", path, len(first))
	return 0
}

// needTerminal is 0 when stdin and stdout are terminals, else it prints why not and returns the exit code.
func needTerminal(c *cli.Ctx, command string) int {
	in, inOK := c.Stdin.(*os.File)
	out, outOK := c.Stdout.(*os.File)
	if !inOK || !outOK || !IsTerminal(in) || !IsTerminal(out) {
		return c.Failf("secret set needs a terminal on stdin and stdout; run it yourself in a terminal (in Claude Code: ! %s)", command)
	}
	return 0
}

// PromptValue reads a value from the terminal without echo, twice (R-AI-4, R-AI-8): it refuses when stdin or stdout is not a terminal, when the two entries
// differ and when the value is empty. The value is returned to the caller that writes or sends it and is never printed. The int is 0, or the exit code after the
// message was printed.
func PromptValue(c *cli.Ctx, command string) (string, int) {
	if code := needTerminal(c, command); code != 0 {
		return "", code
	}
	in := c.Stdin.(*os.File)
	fmt.Fprint(c.Stdout, "value: ")
	first, err := ReadHidden(in)
	fmt.Fprintln(c.Stdout)
	if err != nil {
		return "", c.Failf("reading the value: %v", err)
	}
	fmt.Fprint(c.Stdout, "again: ")
	second, err := ReadHidden(in)
	fmt.Fprintln(c.Stdout)
	if err != nil {
		return "", c.Failf("reading the value: %v", err)
	}
	if first != second {
		return "", c.Failf("the two values differ; nothing written")
	}
	if first == "" {
		return "", c.Failf("the value is empty; nothing written")
	}
	return first, 0
}

// writeFile writes content to path with mode 0600. exclusive makes an existing path an error (O_EXCL, never follows a
// symlink); otherwise the file is written to a temp file in the same directory and renamed over path. A parent directory
// that does not exist is created as 0700 (/etc/dmz/ha: 0750, secretfiles.DirMode).
func writeFile(path string, content []byte, exclusive bool) error {
	dir := filepath.Dir(path)
	if err := secretfiles.PrepareDir(dir); err != nil { // R-SEC-41: 0700, /etc/dmz/ha 0750 group systemd-network
		return cli.Errorf("cannot create %s: %v", dir, err)
	}
	if exclusive {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if os.IsExist(err) {
				return cli.Errorf("%s exists; use --force to replace it", path)
			}
			return cli.Errorf("cannot create %s: %v", path, err)
		}
		if _, err := f.Write(content); err != nil {
			f.Close()
			os.Remove(path)
			return cli.Errorf("writing %s: %v", path, err)
		}
		if err := f.Close(); err != nil {
			os.Remove(path)
			return cli.Errorf("writing %s: %v", path, err)
		}
		return nil
	}
	tmp, err := os.CreateTemp(dir, ".dmz-secret-*")
	if err != nil {
		return cli.Errorf("cannot write in %s: %v", dir, err)
	}
	tmpName := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(tmpName)
		return cli.Errorf("writing %s: %v", path, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(content); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return cli.Errorf("writing %s: %v", path, err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		os.Remove(tmpName)
		return cli.Errorf("writing %s: %v", path, err)
	}
	return nil
}

// Row is one line of `secret check`: the reference and the state of its file. It holds no content.
type Row struct {
	Key     string `json:"key"`
	Path    string `json:"path"`
	Purpose string `json:"purpose"`
	Kind    string `json:"kind"`
	Status  string `json:"status"`
	Mode    string `json:"mode"`
	Size    int64  `json:"size"`
	Owner   string `json:"owner"`
	// Set, SizeClass and MTime are the answer of GET /v1/secrets (R-API-11, R-AI-8): the same function builds both.
	Set       bool   `json:"set"`
	SizeClass string `json:"size_class"`
	MTime     string `json:"mtime,omitempty"`
}

func runCheck(c *cli.Ctx, a *cli.Args) int {
	path := c.ConfigPath(a)
	if f := a.Str("file"); f != "" {
		path = f
	}
	b, err := config.ReadFile(path)
	if err != nil {
		return c.Failf("cannot read %s: %v", path, err)
	}
	doc, err := config.Parse(b)
	if err != nil {
		return c.Failf("%s: invalid YAML: %v", path, err)
	}
	if doc == nil {
		doc = config.NewMap()
	}
	rows := []Row{}
	bad := false
	for _, ref := range secretfiles.Needed(doc) {
		st := secretfiles.Inspect(c.RP(ref.Path))
		if !st.OK() {
			bad = true
		}
		pr := secretfiles.PresenceFromState(ref, st)
		r := Row{Key: ref.Key, Path: ref.Path, Purpose: ref.Purpose, Kind: ref.Kind, Status: st.Status, Owner: st.Owner, Size: st.Size, Set: pr.Set, SizeClass: pr.SizeClass, MTime: pr.MTime}
		if st.Status != secretfiles.StatusMissing {
			r.Mode = fmt.Sprintf("%04o", uint32(st.Mode))
		}
		rows = append(rows, r)
	}
	if a.Bool("json") {
		enc := json.NewEncoder(c.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(rows); err != nil {
			return c.Fail(err)
		}
	} else {
		if len(rows) == 0 {
			c.Println("no secret files referenced")
		}
		for _, r := range rows {
			mode, size := "-", "-"
			if r.Mode != "" {
				mode = r.Mode
				size = fmt.Sprintf("%d bytes", r.Size)
			}
			c.Printf("%-10s  %s  (%s: %s)  %s  %s  owner %s\n", strings.ToUpper(r.Status), r.Path, r.Key, r.Purpose, mode, size, ownerOrDash(r.Owner))
		}
	}
	if bad {
		return 1
	}
	return 0
}

func ownerOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

// PrintPresence prints the answer of GET /v1/secrets of a remote dmzd, as `secret check` prints the local one (R-AI-8), and returns the exit status: 1 when a
// secret is not in place (any status but ok).
func PrintPresence(c *cli.Ctx, list []secretfiles.Presence, asJSON bool) int {
	bad := false
	for _, p := range list {
		if p.Status != secretfiles.StatusOK {
			bad = true
		}
	}
	if asJSON {
		enc := json.NewEncoder(c.Stdout)
		enc.SetIndent("", "  ")
		if list == nil {
			list = []secretfiles.Presence{}
		}
		if err := enc.Encode(list); err != nil {
			return c.Fail(err)
		}
	} else {
		if len(list) == 0 {
			c.Println("no secret files referenced")
		}
		for _, p := range list {
			when := ""
			if p.MTime != "" {
				when = "  " + p.MTime
			}
			c.Printf("%-10s  %s  (%s: %s)  set=%v  %s%s\n", strings.ToUpper(p.Status), p.Path, p.Key, p.Purpose, p.Set, p.SizeClass, when)
		}
	}
	if bad {
		return 1
	}
	return 0
}
