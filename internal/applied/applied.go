// SPDX-License-Identifier: GPL-2.0-only

// Package applied records the last confirmed apply and tells whether gateway.yml changed since (R-CLI-61). Two small files are read and one is written;
// nothing here ever fails an apply or a login.
package applied

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// File is the record, below /var/lib/dmz.
const File = "/var/lib/dmz/applied.json"

// JSONFile is the derived JSON document of the last confirmed apply (R-CFG-57, Q-CFG-10): gateway.yml as strict JSON, rebuilt at every confirm, never edited.
const JSONFile = "/var/lib/dmz/config.json"

// EncodeJSON is the derived JSON document of the gateway.yml text b; an error says why it has none (the document did not load).
func EncodeJSON(b []byte) ([]byte, error) { return config.YAMLToJSON(b) }

// Record is the content of File.
type Record struct {
	Time   string `json:"time"`
	SHA256 string `json:"sha256"`
}

// Encode is the record of the document b applied at now.
func Encode(b []byte, now time.Time) []byte {
	j, _ := json.Marshal(Record{Time: now.UTC().Format(time.RFC3339), SHA256: hashOf(b)})
	return append(j, '\n')
}

func hashOf(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// Write records the confirmed apply of the document at configPath into recordPath (R-CLI-61). Errors are returned for the caller to ignore.
func Write(configPath, recordPath string, now time.Time) error {
	b, err := config.ReadFile(configPath)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(recordPath), 0o755); err != nil {
		return err
	}
	tmp := recordPath + ".tmp"
	if err := os.WriteFile(tmp, Encode(b, now), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp, recordPath); err != nil {
		return err
	}
	// the derived JSON sits beside the record (R-CFG-57); a document that has none does not fail the record
	if j, err := EncodeJSON(b); err == nil {
		jp := filepath.Join(filepath.Dir(recordPath), filepath.Base(JSONFile))
		if err := os.WriteFile(jp+".tmp", j, 0o644); err == nil {
			_ = os.Rename(jp+".tmp", jp)
		}
	}
	return nil
}

// State is the result of Check.
type State struct {
	NoConfig bool      // there is no gateway.yml: nothing to warn about
	Never    bool      // no readable record of a confirmed apply
	Drifted  bool      // the file is newer than the apply and its content differs
	Changed  time.Time // modification time of gateway.yml
	Applied  time.Time // time of the last confirmed apply (zero when Never)
}

// Check compares gateway.yml with the record: the modification time is the first test, the hash removes the false alarm of a touch (R-CLI-61).
func Check(configPath, recordPath string) State {
	st, err := os.Stat(configPath)
	if err != nil {
		return State{NoConfig: true}
	}
	mtime := st.ModTime()
	if config.SplitLayout(configPath) { // R-CFG-58: node.yml is part of the document too
		if ns, err := os.Stat(filepath.Join(filepath.Dir(configPath), config.NodeFile)); err == nil && ns.ModTime().After(mtime) {
			mtime = ns.ModTime()
		}
	}
	s := State{Changed: mtime}
	var r Record
	raw, err := os.ReadFile(recordPath)
	if err == nil {
		err = json.Unmarshal(raw, &r)
	}
	at, terr := time.Parse(time.RFC3339, r.Time)
	if err != nil || terr != nil || r.SHA256 == "" {
		s.Never = true
		return s
	}
	s.Applied = at
	if !mtime.After(at) {
		return s
	}
	b, err := config.ReadFile(configPath)
	if err != nil {
		return s
	}
	s.Drifted = hashOf(b) != r.SHA256
	return s
}

// Wording is the warning text for a State; "" when there is nothing to say.
func Wording(s State, managed bool) string {
	switch {
	case s.NoConfig:
		return ""
	case s.Never:
		return "the configuration exists but no apply has been confirmed yet (the configuration was never applied): run dmzctl validate, then dmzctl apply --check, then dmzctl apply"
	case s.Drifted:
		return driftWording(managed, s)
	}
	return ""
}

// driftWording is the text of the drift warning. managed is the Terraform-managed case (R-CLI-61): a hand edit that the next apply overwrites.
// dmzctl has no `diff` command yet, so the first step is dmzctl validate.
func driftWording(managed bool, s State) string {
	if managed {
		return fmt.Sprintf("the configuration was changed by hand on %s; this box is Terraform-managed, so the next apply will overwrite it: change it in Terraform, or release the box with dmzctl unmanage",
			s.Changed.UTC().Format("2006-01-02"))
	}
	return fmt.Sprintf("the configuration changed %s, after the last confirmed apply (%s): run dmzctl validate, then dmzctl apply --check, then dmzctl apply",
		s.Changed.UTC().Format("2006-01-02 15:04 UTC"), s.Applied.UTC().Format("2006-01-02 15:04 UTC"))
}
