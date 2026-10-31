// SPDX-License-Identifier: GPL-2.0-only

package bootstrap

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

const (
	lockPath    = "/run/dmz/bootstrap.lock"
	backupDir   = "/var/lib/dmz/backup"
	stateDir    = "/var/lib/dmz/bootstrap"
	pairingPath = stateDir + "/pairing.json"
	joinedPath  = stateDir + "/joined.json"
	hostKeyPub  = "/etc/ssh/ssh_host_ed25519_key.pub"
)

// secretAlphabet has no character that keepalived.conf or a shell treats specially: the VRRP PASS is at most 8 characters (R-HA-8).
const secretAlphabet = "abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"

func newSecret(n int) (string, error) {
	out := make([]byte, n)
	max := big.NewInt(int64(len(secretAlphabet)))
	for i := range out {
		k, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		out[i] = secretAlphabet[k.Int64()]
	}
	return string(out), nil
}

// newSyncKey is `head -c 48 /dev/urandom | base64 -w0` (the text of the apply's own error for a missing sync key).
func newSyncKey() (string, error) {
	b := make([]byte, 48)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// ensureDir creates a directory with exactly this mode (a directory that exists is left alone).
func ensureDir(path string, mode os.FileMode) error {
	if fi, err := os.Stat(path); err == nil && fi.IsDir() {
		return nil
	}
	if err := os.MkdirAll(path, mode); err != nil {
		return err
	}
	return os.Chmod(path, mode)
}

// atomicWrite writes through a temporary file of the same directory and renames it into place: a reader sees the old file or the new one.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error { f.Close(); os.Remove(tmp); return err }
	if err := f.Chmod(mode); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// backup copies an existing file to <backupDir>/<name>.<UTC time> (directory 0700, copy 0600) before it is replaced. A missing file needs none.
func backup(c *cli.Ctx, path string) (string, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	dir := c.RP(backupDir)
	if err := ensureDir(filepath.Dir(dir), 0o755); err != nil {
		return "", err
	}
	if err := ensureDir(dir, 0o700); err != nil {
		return "", err
	}
	name := filepath.Base(filepath.Dir(path)) + "-" + filepath.Base(path) + "." + c.Now().UTC().Format("20060102T150405Z")
	dst := filepath.Join(dir, name)
	if err := atomicWrite(dst, b, 0o600); err != nil {
		return "", err
	}
	return dst, nil
}

// secretMode refuses a secret file that group or other can touch, or that root does not own (not checked under a scratch $DMZ_ROOT): R-HA-8.
func secretMode(c *cli.Ctx, path string) error {
	fi, err := os.Stat(path)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s has mode %04o: it must be 0600 (chmod 600 %s); bootstrap never loosens or silently fixes a secret file", path, fi.Mode().Perm(), path)
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && c.Root() == "" && st.Uid != 0 {
		return fmt.Errorf("%s is not owned by root (chown root: %s)", path, path)
	}
	return nil
}

// lock takes the bootstrap lock: a second run (or a second terminal) is refused instead of racing the first. The lock dies with the process, so a crash
// leaves nothing behind.
func lock(c *cli.Ctx) (release func(), err error) {
	p := c.RP(lockPath)
	if err := ensureDir(filepath.Dir(p), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, cli.Errorf("another dmzctl bootstrap is running (%s is locked); wait for it to finish", p)
	}
	return func() { syscall.Flock(int(f.Fd()), syscall.LOCK_UN); f.Close() }, nil
}

func nowUnix(c *cli.Ctx) int64 { return c.Now().Unix() }

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05Z") }
