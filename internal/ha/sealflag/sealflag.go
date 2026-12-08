// SPDX-License-Identifier: GPL-2.0-only

// Package sealflag is the per-node seal on a pair's secrets (R-HA-52, R-HA-53; Q-CLI-22). While the seal is on, the commands that would overwrite the pair's
// secrets or pin refuse and name `dmzctl ha seal off`. The flag is one small file under /var/lib/dmz/ha (on disk, not tmpfs), separate from maintenance
// (/run/dmz/ha.maint, R-HA-6). It is not the sealed exchange of internal/ha/seal (R-HA-24): that one is a cipher, this one is a lock.
package sealflag

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Command is what a refusal tells the admin to run.
const Command = "dmzctl ha seal off"

// State is the content of the flag file.
type State struct {
	Sealed bool   `json:"sealed"`
	At     string `json:"at"`            // RFC 3339, UTC: when the flag last changed
	By     string `json:"by,omitempty"`  // who: the sudo user, or the name of the command that switched it on by itself
	How    string `json:"how,omitempty"` // manual or auto (bootstrap, ha add)
}

// Read returns the state; an absent file is "off". A damaged file is reported and counts as on: a seal that cannot be read must not open itself.
func Read(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{Sealed: true}, fmt.Errorf("cannot read %s: %w", path, err)
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return State{Sealed: true}, fmt.Errorf("%s is damaged (%v): treated as sealed; remove it or run %s", path, err, Command)
	}
	return s, nil
}

// On reports whether the seal is on.
func On(path string) bool { s, _ := Read(path); return s.Sealed }

// Set writes the flag (0600, replaced atomically).
func Set(path string, on bool, now time.Time, by, how string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, _ := json.Marshal(State{Sealed: on, At: now.UTC().Format(time.RFC3339), By: by, How: how})
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Refuse is nil when the seal is off, else the refusal for what the caller was about to do. what is a phrase such as "bootstrap --join".
func Refuse(path, what string) error {
	if !On(path) {
		return nil
	}
	return fmt.Errorf("%s refused: this node's pair secrets are sealed (R-HA-52). Lift the seal deliberately with `%s`, then run it again", what, Command)
}

// Log appends one line to the pair log, best effort (the same file and form as `dmzctl ha pair`).
func Log(path string, now time.Time, line string) {
	if os.MkdirAll(filepath.Dir(path), 0o700) != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintf(f, "%s %s\n", now.UTC().Format(time.RFC3339), line)
}

// AutoSeal turns the seal on for the node that is the configured primary when pairing completes (R-HA-53): role is node.yml's, not the VRRP state. It does
// nothing for any other role and returns whether it sealed.
func AutoSeal(path, logPath, role, by string, now time.Time) (bool, error) {
	if role != "primary" {
		return false, nil
	}
	if err := Set(path, true, now, by, "auto"); err != nil {
		return false, err
	}
	Log(logPath, now, "seal on (auto, "+by+": the primary, pairing complete)")
	return true, nil
}
