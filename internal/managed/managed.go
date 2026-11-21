// SPDX-License-Identifier: GPL-2.0-only

// Package managed is the per-box ownership marker of R-CLI-57: once Terraform has applied to a node, dmzctl and dmzd-webbs refuse to rewrite its
// configuration; the only release is `dmzctl unmanage` on the node.
package managed

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// Marker and ReleaseFile are below $DMZ_ROOT like every state file (R-CLI-2).
const (
	Marker      = paths.StateDir + "/managed"
	ReleaseFile = paths.StateDir + "/unmanaged.json"
	Terraform   = "terraform"
)

// Mark is the content of the marker.
type Mark struct {
	By    string    `json:"by"`
	Since time.Time `json:"since"`
}

// ReleaseRecord is the record that a box left Terraform (read by the doctor).
type ReleaseRecord struct {
	At time.Time `json:"at"`
}

// Read returns the marker, or nil when the box is not managed.
func Read(root string) (*Mark, error) {
	b, err := os.ReadFile(paths.RP(root, Marker))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var m Mark
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("%s: %w", Marker, err)
	}
	if m.By == "" {
		m.By = Terraform
	}
	return &m, nil
}

func writeFile(path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Write marks the box as Terraform-managed. An existing marker is left as it is (R-CLI-57: the first apply writes it). A new adoption clears an
// earlier release record.
func Write(root string, now time.Time) error {
	if m, err := Read(root); err == nil && m != nil {
		return nil
	}
	if err := writeFile(paths.RP(root, Marker), Mark{By: Terraform, Since: now.UTC()}); err != nil {
		return err
	}
	if err := os.Remove(paths.RP(root, ReleaseFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Remove deletes the marker; no marker is not an error.
func Remove(root string) error {
	if err := os.Remove(paths.RP(root, Marker)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

// Release removes the marker and records the time for the doctor.
func Release(root string, now time.Time) error {
	if err := writeFile(paths.RP(root, ReleaseFile), ReleaseRecord{At: now.UTC()}); err != nil {
		return err
	}
	return Remove(root)
}

// Released returns the release record, or nil.
func Released(root string) (*ReleaseRecord, error) {
	b, err := os.ReadFile(paths.RP(root, ReleaseFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r ReleaseRecord
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, err
	}
	return &r, nil
}

// Refuse returns the refusal for `what` (for example "apply") when the box is Terraform-managed, else nil (R-CLI-57).
func Refuse(root, what string) error {
	m, err := Read(root)
	if err != nil || m == nil {
		return nil
	}
	return fmt.Errorf("%s refused: this box is Terraform-managed (since %s, %s): change it with Terraform, or release it with `dmzctl unmanage` on the console",
		what, m.Since.UTC().Format(time.RFC3339), Marker)
}
