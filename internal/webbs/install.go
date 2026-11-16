// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Target is where an installed draft goes: the configuration the daemon reads (docs/QUICKSTART.md).
const Target = "/etc/dmz/gateway.yml"

// BackupDir receives the copy of a replaced file (the rule of dmzctl bootstrap: every replaced file is copied first).
const BackupDir = "/var/lib/dmz/backup"

// Install copies a validated draft to target. It runs as root (the caller checks), refuses a draft the validator rejects, refuses
// to replace an existing file unless replace is set, and keeps a copy of the replaced file in backupDir.
func Install(src, target, backupDir string, replace bool, now time.Time) error {
	b, err := os.ReadFile(src)
	if err != nil {
		return err
	}
	if msgs := Validate(b); len(msgs) > 0 {
		return fmt.Errorf("%s is not valid: %v", src, msgs)
	}
	if old, err := os.ReadFile(target); err == nil {
		if !replace {
			return fmt.Errorf("%s exists: run again with --replace to replace it (the old file is kept in %s)", target, backupDir)
		}
		if err := os.MkdirAll(backupDir, 0o700); err != nil {
			return err
		}
		bak := filepath.Join(backupDir, filepath.Base(target)+"."+now.UTC().Format("20060102T150405Z"))
		if err := os.WriteFile(bak, old, 0o600); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(target), "."+filepath.Base(target)+".tmp-")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(0o640); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), target)
}
