// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Announcement is the content of /run/dmz/webbs-mode (R-WEB-59): the codes the console login message shows while webbs mode is on.
type Announcement struct {
	WebbsCode   string `json:"webbs_code"`   // the one-time login code (R-WEB-2); empty once it was used
	PairingCode string `json:"pairing_code"` // the pairing code (R-WEB-20)
	Pairing     bool   `json:"pairing"`      // the pairing channel is listening
}

// Announcer keeps the announce file in step with the server and tells all consoles when pairing mode starts and ends (R-WEB-59).
// The file is mode 0644 on purpose: both codes are one-time and meant to be shown in the console MOTD.
type Announcer struct {
	Path  string
	Until time.Time              // when webbs mode ends, for the wall text; zero: not named
	Wall  func(msg string) error // sends msg to all consoles; nil: no message
	mu    sync.Mutex
	last  *Announcement
	on    bool // the last announcement had pairing on
}

// WriteAnnounce writes the file atomically (a temporary file in the same folder, then a rename). When the folder is not writable for this
// user (dmzd-webbs runs unprivileged and /run/dmz belongs to root) it rewrites the pre-created file in place.
func WriteAnnounce(path string, a Announcement) error {
	b, err := json.Marshal(a)
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if tmp, err := os.CreateTemp(filepath.Dir(path), ".webbs-mode-*"); err == nil {
		name := tmp.Name()
		_, werr := tmp.Write(b)
		cerr := tmp.Close()
		if werr == nil && cerr == nil && os.Chmod(name, 0o644) == nil && os.Rename(name, path) == nil {
			return nil
		}
		_ = os.Remove(name)
	}
	return os.WriteFile(path, b, 0o644) // in place: the file was made for this user by `dmzctl webbs on`
}

// Update writes the announcement when it changed and sends the wall message when pairing mode turned on or off.
func (n *Announcer) Update(a Announcement) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.last != nil && *n.last == a {
		return nil
	}
	if err := WriteAnnounce(n.Path, a); err != nil {
		return err
	}
	n.last = &a
	if a.Pairing != n.on {
		n.on = a.Pairing
		n.wall(a.Pairing)
	}
	return nil
}

// Close removes the file (best effort: `dmzctl webbs off` and the unit remove it too) and tells the consoles when pairing was on.
func (n *Announcer) Close() {
	n.mu.Lock()
	defer n.mu.Unlock()
	_ = os.Remove(n.Path)
	if n.on {
		n.on = false
		n.wall(false)
	}
}

func (n *Announcer) wall(on bool) {
	if n.Wall == nil {
		return
	}
	msg := "dmzd-webbs: pairing mode has ENDED on this node."
	if on {
		msg = "dmzd-webbs: pairing mode is ENABLED on this node"
		if !n.Until.IsZero() {
			msg += " until " + n.Until.Format("15:04 MST")
		}
		msg += ". The pairing code is in the console login message (dmzctl motd). Another node can pair with it now."
	}
	_ = n.Wall(msg)
}

// AnnounceState is what the file should say now: the login code until it is used, the pairing code, and whether the pairing channel is
// listening (it is not after too many wrong codes, after a peer has paired, or while it could not start).
func (s *Server) AnnounceState() Announcement {
	s.mu.Lock()
	used, perr := s.session != "", s.pairErr
	s.mu.Unlock()
	a := Announcement{}
	if !used {
		a.WebbsCode = s.code
	}
	if p := s.pair; p != nil {
		a.PairingCode = p.Code()
		a.Pairing = perr == nil && !p.Off() && p.PairedBy() == nil && p.Link() == nil
	}
	return a
}
