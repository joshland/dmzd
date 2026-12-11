// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"encoding/json"
	"errors"
	"os"
	"slices"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/validate"
)

// R-HA-57 (Q-HA-56): the sync block. `sync: {block: [...], reason: ...}` in dmzd.yml names the categories this node neither sends to nor takes from
// its HA peer: a top-level section of dmzd.yml, `tokens`, `keys`, `zones`, or `all`. The section is never copied, and a block on either node wins: the
// sender leaves out what either node blocks, and the receiver refuses a blocked category that would change. A difference in a blocked category is
// intended: shown, never alarmed (AL-HA-14, AL-HA-15, AL-HA-16), and a block that stands longer than SyncBlockLimit is AL-HA-32 (info).

// SyncBlock is one node's block: the configured one, or `all` while `dmzctl ha sync off` is on.
type SyncBlock struct {
	Block  []string `json:"block,omitempty"`
	Reason string   `json:"reason,omitempty"`
}

// Blocks reports whether the block holds the category.
func (b SyncBlock) Blocks(cat string) bool {
	return slices.Contains(b.Block, validate.SyncAll) || slices.Contains(b.Block, cat)
}

// All reports whether every category is blocked.
func (b SyncBlock) All() bool { return slices.Contains(b.Block, validate.SyncAll) }

// SyncBlockOf reads the `sync` section of a document; an absent or malformed section is no block (the validator refuses a malformed one).
func SyncBlockOf(doc []byte) SyncBlock {
	v, err := config.Parse(doc)
	if err != nil {
		return SyncBlock{}
	}
	m, ok := v.(*config.Map)
	if !ok {
		return SyncBlock{}
	}
	sv, _ := m.Get(validate.SyncKey)
	sm, ok := sv.(*config.Map)
	if !ok {
		return SyncBlock{}
	}
	var out SyncBlock
	if l, ok := cfgGet(sm, "block").([]any); ok {
		for _, x := range l {
			if s, ok := x.(string); ok {
				out.Block = append(out.Block, s)
			}
		}
	}
	out.Reason, _ = cfgGet(sm, "reason").(string)
	out.Reason = strings.TrimSpace(out.Reason)
	return out
}

func cfgGet(m *config.Map, k string) any { v, _ := m.Get(k); return v }

// localBlock is this node's configured block (dmzd.yml on disk); a file that cannot be read is no block.
func (s *Service) localBlock() SyncBlock {
	b, err := config.ReadFile(s.configPath())
	if err != nil {
		return SyncBlock{}
	}
	return SyncBlockOf(b)
}

// SyncBlockedError refuses a sync step because a category is blocked, on this node (Peer false) or on the peer. It is the state, not a failed attempt:
// it is never recorded as one. Its text carries BlockedMarker so a node that receives it from its peer can tell it from a failure.
type SyncBlockedError struct {
	Peer   bool
	Cats   []string
	Reason string
}

// BlockedMarker is in the text of every SyncBlockedError, also as the peer's answer reaches this node.
const BlockedMarker = "blocked by sync.block"

func (e *SyncBlockedError) Error() string {
	who := "this node"
	if e.Peer {
		who = "the peer"
	}
	m := strings.Join(e.Cats, ", ") + ": " + BlockedMarker + " on " + who
	if e.Reason != "" {
		m += " (" + e.Reason + ")"
	}
	return m + "; remove it from sync.block in that node's dmzd.yml to sync it again (R-HA-57)"
}

// isBlocked is true for a SyncBlockedError, here or as the peer's answer.
func isBlocked(err error) bool {
	var be *SyncBlockedError
	return errors.As(err, &be) || (err != nil && strings.Contains(err.Error(), BlockedMarker))
}

// skipped is the categories either block holds, of the given names, sorted.
func skipped(names []string, mine, theirs []string) []string {
	a, b := SyncBlock{Block: mine}, SyncBlock{Block: theirs}
	var out []string
	for _, n := range names {
		if a.Blocks(n) || b.Blocks(n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// withoutBlocked is the section digests without the sections either node blocks: what the drift alarm compares.
func withoutBlocked(d map[string]string, skip []string) map[string]string {
	out := make(map[string]string, len(d))
	for k, v := range d {
		if !slices.Contains(skip, k) {
			out[k] = v
		}
	}
	return out
}

// SyncBlockLimit is how long a block may stand before AL-HA-32 reminds the operator of it (Q-HA-56, owner: "the alert is the correct approach").
const SyncBlockLimit = 7 * 24 * time.Hour

// SyncBlockSince keeps, by category, when this node first saw the category blocked (/var/lib/dmz/ha-sync-block.json): a configuration has no time of
// its own. A category no longer blocked is dropped; the file is rewritten only when the set changes. The `dmzctl ha sync off` switch has its own time.
func SyncBlockSince(root string, b SyncBlock, now time.Time) map[string]time.Time {
	p := paths.RP(root, paths.HASyncBlockSeen)
	seen := map[string]time.Time{}
	if raw, err := os.ReadFile(p); err == nil {
		_ = json.Unmarshal(raw, &seen)
	}
	out := map[string]time.Time{}
	for _, c := range b.Block {
		if t, ok := seen[c]; ok {
			out[c] = t
		} else {
			out[c] = now.UTC()
		}
	}
	changed := len(out) != len(seen)
	for c, t := range out {
		changed = changed || !seen[c].Equal(t)
	}
	if changed {
		if len(out) == 0 {
			_ = os.Remove(p)
		} else {
			_ = writeJSONAtomic(p, out, 0o644)
		}
	}
	return out
}

// blockedWhere names the node whose block holds the category: "here", "peer", "both", or "".
func blockedWhere(here, peer SyncBlock, cat string) string {
	switch h, p := here.Blocks(cat), peer.Blocks(cat); {
	case h && p:
		return "both"
	case h:
		return "here"
	case p:
		return "peer"
	}
	return ""
}

// SyncSwitchSubject is the AL-HA-32 subject of the `dmzctl ha sync off` switch, beside the configured categories.
const SyncSwitchSubject = "sync off"
