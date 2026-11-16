// SPDX-License-Identifier: GPL-2.0-only

//go:build !js

package secretfiles

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
)

// MaxSecretFile is the most Read takes from a file: a secret is a line, not a document.
const MaxSecretFile = 64 << 10

// Policy is what Read demands of a secret file beyond R-SEC-16's fixed rules.
type Policy struct {
	MinLen int // the first line, trimmed, is at least this many bytes (0: no bound)
	MaxLen int // and at most this many (0: no bound)
}

// Read is the one way a dmz tool reads a secret file (R-SEC-16, S-13). It opens the path with O_NOFOLLOW (a symlink is refused, the last component
// only: the directories are root's), checks the open descriptor with fstat (a regular file, owned by root or by the running user, no group or other
// permission bits), reads at most MaxSecretFile bytes and returns the first non-empty line with the surrounding white space removed. A file that
// fails any of this is an error naming the file; the error never contains the content.
func Read(path string, p Policy) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		if errors.Is(err, syscall.ELOOP) {
			return nil, fmt.Errorf("%s is a symbolic link: refused", path)
		}
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	switch {
	case !fi.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case !ok:
		return nil, fmt.Errorf("%s: cannot read its owner", path)
	case st.Uid != 0 && int(st.Uid) != os.Geteuid():
		return nil, fmt.Errorf("%s is owned by uid %d: it must be owned by root or the running user", path, st.Uid)
	case fi.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s has mode %04o: it must have no group or other permission bits (chmod 600)", path, fi.Mode().Perm())
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxSecretFile+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxSecretFile {
		return nil, fmt.Errorf("%s is larger than %d bytes", path, MaxSecretFile)
	}
	line := FirstLine(raw)
	switch {
	case len(line) == 0:
		return nil, fmt.Errorf("%s is empty", path)
	case p.MinLen > 0 && len(line) < p.MinLen:
		return nil, fmt.Errorf("%s holds %d bytes: at least %d are needed", path, len(line), p.MinLen)
	case p.MaxLen > 0 && len(line) > p.MaxLen:
		return nil, fmt.Errorf("%s holds %d bytes: at most %d are allowed", path, len(line), p.MaxLen)
	}
	return line, nil
}

// FirstLine returns the first line of raw that is not blank, trimmed of white space.
func FirstLine(raw []byte) []byte {
	for _, ln := range bytes.Split(raw, []byte("\n")) {
		if t := bytes.TrimSpace(ln); len(t) > 0 {
			return t
		}
	}
	return nil
}
