// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// The sync switch and the sync result (Q-HA-12, R-HA-18). The nodes of an HA pair normally keep their shared configuration equal; for a stepped migration or an A/B test
// the operator switches sync OFF on a node on purpose. While it is off nothing is pushed to the node, it pushes nothing and pulls no keys, and a difference between the
// nodes is intended (shown, never silent). Every push, pull and key sync leaves its result in a state file, so a failure has a clear message and an alarm.

// SyncHold is the switch, as it lies in /var/lib/dmz/ha-sync-hold.json. The zero value is "sync on".
type SyncHold struct {
	Off    bool      `json:"off"`
	Reason string    `json:"reason,omitempty"`
	By     string    `json:"by,omitempty"` // who switched it off (the OS user, or the API token name)
	Since  time.Time `json:"since,omitempty"`
}

// ReadSyncHold reads the switch; a missing file is "sync on".
func ReadSyncHold(root string) (SyncHold, error) {
	var h SyncHold
	b, err := os.ReadFile(paths.RP(root, paths.HASyncHold))
	if errors.Is(err, os.ErrNotExist) {
		return h, nil
	}
	if err != nil {
		return h, err
	}
	if err := json.Unmarshal(b, &h); err != nil {
		return h, fmt.Errorf("%s is corrupt: %w", paths.HASyncHold, err)
	}
	return h, nil
}

// SetSyncHold switches sync off (with the reason, who and when) or back on (the file is removed).
func SetSyncHold(root string, off bool, reason, by string) error {
	p := paths.RP(root, paths.HASyncHold)
	if !off {
		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		return nil
	}
	return writeJSONAtomic(p, SyncHold{Off: true, Reason: strings.TrimSpace(reason), By: by, Since: time.Now().UTC()}, 0o644)
}

// SyncOffError is the refusal of a sync attempt (by this node, or by the peer's answer) because the switch is off; the API answers it with 409.
type SyncOffError struct{ Hold SyncHold }

func (e *SyncOffError) Error() string { return e.Hold.Message() }

// checkSyncOn is nil when sync is on, else the SyncOffError that every incoming and outgoing sync call returns first.
func checkSyncOn(root string) error {
	h, err := ReadSyncHold(root)
	if err != nil {
		return err
	}
	if h.Off {
		return &SyncOffError{Hold: h}
	}
	return nil
}

// Message is the text that names the switch: used by every refusal and by the status.
func (h SyncHold) Message() string {
	m := "sync is switched off on this node"
	if !h.Since.IsZero() {
		m += " since " + h.Since.Format("2006-01-02 15:04 MST")
	}
	if h.By != "" {
		m += " by " + h.By
	}
	if h.Reason != "" {
		m += " (" + h.Reason + ")"
	}
	return m + "; `dmzctl ha sync on` switches it back on"
}

// SyncResult is the last attempt of one kind of sync ("push": this node's shared sections to the peer; "pull": none yet; "keys": the tunnel keys from the primary).
type SyncResult struct {
	Kind   string    `json:"kind"`
	At     time.Time `json:"at"`
	OK     bool      `json:"ok"`
	Cause  string    `json:"cause,omitempty"`  // a short name of what went wrong: unreachable, pin, token, off, version-skew, schema-skew, refused, rolled-back, unknown
	Error  string    `json:"error,omitempty"`  // the clear message (what this node expected, what happened, what to do)
	Detail string    `json:"detail,omitempty"` // the raw error
}

// SyncResults is the state file: the last result by kind.
type SyncResults map[string]SyncResult

// ReadSyncResults reads the state file; a missing file is empty.
func ReadSyncResults(root string) (SyncResults, error) {
	out := SyncResults{}
	b, err := os.ReadFile(paths.RP(root, paths.HASyncLast))
	if errors.Is(err, os.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return out, err
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return SyncResults{}, fmt.Errorf("%s is corrupt: %w", paths.HASyncLast, err)
	}
	return out, nil
}

// RecordSync stores the outcome of an attempt. err nil is success. A failure is turned into the clear message (ExplainSync). Best effort: a state file that cannot be
// written must not turn a sync into a failure.
func RecordSync(root, kind string, err error) {
	all, _ := ReadSyncResults(root)
	r := SyncResult{Kind: kind, At: time.Now().UTC(), OK: err == nil}
	if err != nil {
		r.Cause, r.Error = ExplainSync(kind, err)
		r.Detail = err.Error()
	}
	all[kind] = r
	_ = writeJSONAtomic(paths.RP(root, paths.HASyncLast), all, 0o644)
}

// ExplainSync turns the error of a sync attempt into a cause and a message that says what this node expected, what happened and what to do (Q-HA-12: "a clear
// message indicating the sync failure if fw-a cannot transmit the messages it expects to be accepted").
func ExplainSync(kind string, err error) (cause, msg string) {
	e := err.Error()
	what := map[string]string{"push": "send its shared configuration to the peer, which should have planned, applied and confirmed it", "keys": "pull the tunnel keys from the primary", "pull": "pull from the peer"}[kind]
	if what == "" {
		what = "sync with the peer"
	}
	pre := "This node could not " + what + ": "
	switch {
	case strings.Contains(e, "the peer answered") && strings.Contains(e, "sync is switched off"):
		return "off", pre + "the peer has sync switched off (" + e + "). Nothing was changed. Switch it on at the peer (`dmzctl ha sync on`) when the stepped change is done."
	case strings.Contains(e, "pair protocol skew"):
		return "version-skew", pre + e
	case strings.Contains(e, "schema skew"): // R-CFG-68: two layouts of the files; nothing was changed
		return "schema-skew", pre + e + ". Nothing was changed."
	case strings.Contains(e, "sync is switched off on this node"):
		return "off", pre + e
	case strings.Contains(e, "is not the pinned one"):
		return "pin", pre + "the peer's certificate is not the one pinned in admin.peer (" + e + "). Nothing was sent. Check the peer, and admin.peer.api_cert_sha256, before anything else: this is also what a stranger in the middle looks like."
	case strings.Contains(e, "answered 401") || strings.Contains(e, "answered 403") || strings.Contains(e, "bearer token") || strings.Contains(e, "unknown token"):
		return "token", pre + "the peer refused this node's token (" + e + "). Nothing was changed. The token file in admin.peer (admin.peer.api_token_file) needs a token of scope peer that the peer made and knows."
	case strings.Contains(e, "asked it to roll back") || strings.Contains(e, "will roll it back") || strings.Contains(e, "rolled back"):
		return "rolled-back", pre + e + ". The peer was asked to roll back (or its rollback timer will), so it keeps its old configuration; look at its journal before pushing again."
	case strings.Contains(e, "the peer is unreachable") || strings.Contains(e, "no peer is configured") || strings.Contains(e, "no such host") || strings.Contains(e, "connection refused") || strings.Contains(e, "i/o timeout"):
		return "unreachable", pre + "the peer cannot be reached (" + e + "). Nothing was sent. The nodes keep their own configuration; the drift alarm stays until a push gets through."
	case strings.Contains(e, "cannot take these sections") || strings.Contains(e, "plan fails") || strings.Contains(e, "apply failed") || strings.Contains(e, "answered 4") || strings.Contains(e, "answered 5"):
		return "refused", pre + "the peer refused or failed it (" + e + "). Read the peer's message; nothing on this node changed."
	}
	return "unknown", pre + e
}

func writeJSONAtomic(path string, v any, mode os.FileMode) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
