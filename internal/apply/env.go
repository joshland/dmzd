// SPDX-License-Identifier: GPL-2.0-only

// Package apply is the apply engine (spec 12 part A, R-APPLY-1 to R-APPLY-47): it installs a plan, converges services and runs the handlers
// with the formula's semantics. Every side effect goes through two interfaces, FS and Runner, so the engine is tested without root by
// recording the commands and keeping files in memory.
package apply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Cmd is a command to run. Exactly one of Argv and Shell is set; Shell runs under `sh -c`.
type Cmd struct {
	Argv  []string
	Shell string
	Stdin string
}

func (c Cmd) String() string {
	if c.Shell != "" {
		return "sh -c " + c.Shell
	}
	return strings.Join(c.Argv, " ")
}

// Result is the outcome of a command. Err is set only when the command could not be started.
type Result struct {
	Stdout, Stderr string
	Code           int
	Err            error
}

// OK reports a command that ran and exited 0.
func (r Result) OK() bool { return r.Err == nil && r.Code == 0 }

// Runner runs commands on the host. Paths in a command are real paths (never prefixed by the engine's root).
type Runner interface {
	Run(ctx context.Context, c Cmd) Result
}

// OSRunner runs commands with os/exec.
type OSRunner struct{}

// PipeWait is how long a command's output is still read after the command exits. A command that starts a daemon (dhcpcd -b) may leave it holding the
// output pipes; without the bound the apply waits for the daemon to exit (rig run 956: SW13, the R-SW-46 handler, an apply that never returned).
var PipeWait = 3 * time.Second

func (OSRunner) Run(ctx context.Context, c Cmd) Result {
	var cmd *exec.Cmd
	if c.Shell != "" {
		cmd = exec.CommandContext(ctx, "sh", "-c", c.Shell)
	} else {
		cmd = exec.CommandContext(ctx, c.Argv[0], c.Argv[1:]...)
	}
	var out, errb bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if c.Stdin != "" {
		cmd.Stdin = strings.NewReader(c.Stdin)
	}
	cmd.WaitDelay = PipeWait
	err := cmd.Run()
	res := Result{Stdout: out.String(), Stderr: errb.String()}
	var ee *exec.ExitError
	switch {
	case err == nil:
	case errors.Is(err, exec.ErrWaitDelay): // the command exited 0; something it started still held the output pipes
	case errors.As(err, &ee):
		res.Code = ee.ExitCode()
	default:
		res.Err, res.Code = err, 127
	}
	return res
}

// Info describes a file.
type Info struct {
	Mode          uint32 // permission bits
	Owner, Group  string
	IsDir, IsLink bool
	Size          int64
	LinkTarget    string
}

// FS is the file system the engine writes to. Paths are virtual (as on the host); an implementation may prefix a root.
type FS interface {
	ReadFile(path string) ([]byte, error)
	Lstat(path string) (Info, error) // does not follow symlinks; fs.ErrNotExist when missing
	Stat(path string) (Info, error)  // follows symlinks
	MkdirAll(path string) error      // missing directories only; existing permissions are never changed
	MkdirMode(path string, mode uint32) error
	WriteFile(path string, data []byte, mode uint32) error // plain create or replace (no atomic rename)
	// WriteTemp writes data to a new file in dir and returns its virtual path.
	WriteTemp(dir string, data []byte, mode uint32) (string, error)
	Rename(from, to string) error
	Remove(path string) error
	Chown(path, owner, group string) error
	Chmod(path string, mode uint32) error
	Symlink(target, path string) error
	Readlink(path string) (string, error)
	Glob(pattern string) ([]string, error) // shell glob over virtual paths, sorted
	ReadDir(dir string) ([]string, error)
	// Real is the path a command sees for a virtual path (the root prefix applied).
	Real(path string) string
	// HasGroup reports whether a group exists on the host.
	HasGroup(name string) bool
	// ReadSecret reads a secret file as R-SEC-16 says: opened with O_NOFOLLOW (a symlink is an error), the metadata taken from the open descriptor, not from a
	// second lookup of the path, and at most 64 KiB read.
	ReadSecret(path string) ([]byte, Info, error)
	// WriteDurable replaces path with data so that a crash leaves the old or the new content, never a part: temp file in the same directory, fsync,
	// rename, fsync of the directory (R-APPLY-55).
	WriteDurable(path string, data []byte, mode uint32) error
	// Lock takes the exclusive apply lock at path (R-APPLY-54); wait false returns *BusyError when it is held.
	Lock(path string, wait bool) (release func(), err error)
}

// OSFS is the real file system below Root ("" = the real root).
type OSFS struct {
	Root    string
	NoChown bool // do not change owners (unprivileged runs)
}

func (o OSFS) Real(p string) string {
	if o.Root == "" {
		return p
	}
	return filepath.Join(o.Root, p)
}

func info(fi os.FileInfo, real string) Info {
	i := Info{Mode: uint32(fi.Mode().Perm()), IsDir: fi.IsDir(), IsLink: fi.Mode()&os.ModeSymlink != 0, Size: fi.Size()}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok {
		if u, err := user.LookupId(strconv.Itoa(int(st.Uid))); err == nil {
			i.Owner = u.Username
		} else {
			i.Owner = strconv.Itoa(int(st.Uid))
		}
		if g, err := user.LookupGroupId(strconv.Itoa(int(st.Gid))); err == nil {
			i.Group = g.Name
		} else {
			i.Group = strconv.Itoa(int(st.Gid))
		}
	}
	if i.IsLink {
		i.LinkTarget, _ = os.Readlink(real)
	}
	return i
}

func (o OSFS) ReadFile(p string) ([]byte, error) { return os.ReadFile(o.Real(p)) }
func (o OSFS) Lstat(p string) (Info, error) {
	fi, err := os.Lstat(o.Real(p))
	if err != nil {
		return Info{}, err
	}
	return info(fi, o.Real(p)), nil
}
func (o OSFS) Stat(p string) (Info, error) {
	fi, err := os.Stat(o.Real(p))
	if err != nil {
		return Info{}, err
	}
	return info(fi, o.Real(p)), nil
}
func (o OSFS) MkdirAll(p string) error { return os.MkdirAll(o.Real(p), 0o755) }
func (o OSFS) MkdirMode(p string, mode uint32) error {
	if err := os.MkdirAll(o.Real(p), fs.FileMode(mode)); err != nil {
		return err
	}
	return os.Chmod(o.Real(p), fs.FileMode(mode))
}
func (o OSFS) WriteFile(p string, data []byte, mode uint32) error {
	if err := os.WriteFile(o.Real(p), data, fs.FileMode(mode)); err != nil {
		return err
	}
	return os.Chmod(o.Real(p), fs.FileMode(mode))
}
func (o OSFS) WriteTemp(dir string, data []byte, mode uint32) (string, error) {
	f, err := os.CreateTemp(o.Real(dir), ".dmz-tmp-*")
	if err != nil {
		return "", err
	}
	name := f.Name()
	_, werr := f.Write(data)
	cerr := f.Close()
	if err := errors.Join(werr, cerr, os.Chmod(name, fs.FileMode(mode))); err != nil {
		os.Remove(name)
		return "", err
	}
	if o.Root != "" {
		name = strings.TrimPrefix(name, strings.TrimRight(o.Root, "/"))
	}
	return name, nil
}

// ReadSecret is R-SEC-16 for the engine: no symlink, fstat on the descriptor.
func (o OSFS) ReadSecret(p string) ([]byte, Info, error) {
	f, err := os.OpenFile(o.Real(p), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, Info{}, fmt.Errorf("%s is a symbolic link: refused", p)
		}
		return nil, Info{}, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, Info{}, err
	}
	if !fi.Mode().IsRegular() {
		return nil, Info{}, fmt.Errorf("%s is not a regular file", p)
	}
	b, err := io.ReadAll(io.LimitReader(f, 64<<10))
	return b, info(fi, o.Real(p)), err
}

// WriteDurable is the crash-safe replace of R-APPLY-55.
func (o OSFS) WriteDurable(p string, data []byte, mode uint32) error {
	real := o.Real(p)
	dir := filepath.Dir(real)
	f, err := os.CreateTemp(dir, ".dmz-dur-*")
	if err != nil {
		return err
	}
	name := f.Name()
	_, werr := f.Write(data)
	var serr error
	if werr == nil {
		serr = f.Sync()
	}
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr, os.Chmod(name, fs.FileMode(mode))); err != nil {
		os.Remove(name)
		return err
	}
	if err := os.Rename(name, real); err != nil {
		os.Remove(name)
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}
func (o OSFS) Rename(a, b string) error { return os.Rename(o.Real(a), o.Real(b)) }
func (o OSFS) Remove(p string) error    { return os.Remove(o.Real(p)) }
func (o OSFS) Chown(p, owner, group string) error {
	if o.NoChown {
		return nil
	}
	uid, gid := -1, -1
	if owner != "" {
		u, err := user.Lookup(owner)
		if err != nil {
			return err
		}
		uid, _ = strconv.Atoi(u.Uid)
	}
	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			return err
		}
		gid, _ = strconv.Atoi(g.Gid)
	}
	return os.Lchown(o.Real(p), uid, gid)
}
func (o OSFS) Chmod(p string, mode uint32) error { return os.Chmod(o.Real(p), fs.FileMode(mode)) }
func (o OSFS) Symlink(t, p string) error         { return os.Symlink(t, o.Real(p)) }
func (o OSFS) Readlink(p string) (string, error) { return os.Readlink(o.Real(p)) }
func (o OSFS) Glob(pattern string) ([]string, error) {
	m, err := filepath.Glob(o.Real(pattern))
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(m))
	for _, x := range m {
		if o.Root != "" {
			x = "/" + strings.TrimPrefix(strings.TrimPrefix(x, strings.TrimRight(o.Root, "/")), "/")
		}
		out = append(out, x)
	}
	sort.Strings(out)
	return out, nil
}
func (o OSFS) ReadDir(d string) ([]string, error) {
	es, err := os.ReadDir(o.Real(d))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	return out, nil
}
func (o OSFS) HasGroup(name string) bool { _, err := user.LookupGroup(name); return err == nil }

func notExist(err error) bool { return errors.Is(err, fs.ErrNotExist) }

func errf(format string, a ...any) error { return fmt.Errorf(format, a...) }
