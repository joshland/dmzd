// SPDX-License-Identifier: GPL-2.0-only

// Package holdflag is the persistent hold of a node (R-HA-59; Q-HA-60): while it is on, the node brings up none of its shared addresses. It is one
// small file on disk (not tmpfs, so a reboot keeps it) that keepalived tracks with weight 0, so a held node is in FAULT from the moment keepalived
// starts and never takes a VIP or the shared WAN address. It is apart from maintenance (/run/dmz/ha.maint, R-HA-6), which a reboot clears and a lone
// node overcomes, and from the guard's own hold (/run/dmz/ha.hold).
package holdflag

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Command is what a refusal or a notice tells the admin to run.
const Command = "dmzctl ha hold off"

// State is what the file says.
type State struct {
	On    bool
	Since time.Time // the file's modification time: when the hold last changed; zero when unknown
}

// Read returns the state. An absent file is off; an unreadable or damaged one counts as on: a hold that cannot be read must not release itself.
func Read(path string) (State, error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return State{}, nil
	}
	if err != nil {
		return State{On: true}, err
	}
	var since time.Time
	if st, e := os.Stat(path); e == nil {
		since = st.ModTime()
	}
	switch strings.TrimSpace(string(b)) {
	case "0", "":
		return State{Since: since}, nil
	case "1":
		return State{On: true, Since: since}, nil
	}
	return State{On: true, Since: since}, errors.New(path + " is damaged: treated as held; `" + Command + "` rewrites it")
}

// On reports whether the node is held.
func On(path string) bool { s, _ := Read(path); return s.On }

// Set writes the file: "1" held, "0" not, the integer keepalived's track_file reads (replaced atomically, 0644).
func Set(path string, on bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	v := "0\n"
	if on {
		v = "1\n"
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, []byte(v), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
