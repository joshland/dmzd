// SPDX-License-Identifier: GPL-2.0-only

package secretfiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrExists is returned by Write when the file is there and force is not set. It never names a value.
var ErrExists = errors.New("secret file exists")

// Write is the one way a tool creates a secret file from a value it holds (R-SEC-38, R-MIG-2 import exception, Q-WEB-4). logical is the path the
// config names (checked with Confine for the Table pattern key, R-SEC-41); real is where it lands (the same, or below $DMZ_ROOT). The directory is
// created with mode 0700 (/etc/dmz/ha: 0750, DirMode), the content is written to a temp file of mode 0600 in the same directory and put in place atomically: without force an
// existing file (or symlink) is never replaced (ErrExists), with force it is renamed over. The value is written with one trailing newline and appears
// in no error text.
func Write(key, logical, real string, value []byte, force bool) error {
	if why := Confine(key, logical); why != "" {
		return fmt.Errorf("%s %s", logical, why)
	}
	if len(value) == 0 {
		return fmt.Errorf("%s: the value is empty", logical)
	}
	if why := CheckValue(key, value); why != "" { // R-SEC-59
		return fmt.Errorf("%s: %s", logical, why)
	}
	dir := filepath.Dir(real)
	if err := PrepareDir(dir); err != nil { // R-SEC-41: 0700, /etc/dmz/ha 0750 group systemd-network
		return fmt.Errorf("cannot create %s: %v", dir, err)
	}
	if _, err := os.Lstat(real); err == nil && !force {
		return fmt.Errorf("%s: %w", logical, ErrExists)
	}
	tmp, err := os.CreateTemp(dir, ".dmz-secret-*")
	if err != nil {
		return fmt.Errorf("cannot write in %s: %v", dir, err)
	}
	name := tmp.Name()
	fail := func(err error) error {
		tmp.Close()
		os.Remove(name)
		return fmt.Errorf("writing %s: %v", logical, err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(append(append([]byte{}, value...), '\n')); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return fmt.Errorf("writing %s: %v", logical, err)
	}
	if force {
		err = os.Rename(name, real)
	} else {
		// link fails when the name exists: an atomic no-clobber, also against a racing writer
		err = os.Link(name, real)
		os.Remove(name)
		if os.IsExist(err) {
			return fmt.Errorf("%s: %w", logical, ErrExists)
		}
	}
	if err != nil {
		os.Remove(name)
		return fmt.Errorf("writing %s: %v", logical, err)
	}
	return nil
}
