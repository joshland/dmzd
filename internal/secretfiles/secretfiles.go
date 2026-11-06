// SPDX-License-Identifier: GPL-2.0-only

// Package secretfiles is the one table of config keys that name a secret file (R-AI-4), and the walk and the metadata
// check that use it. Inspect looks at the file with os.Lstat only: it never opens or reads it, so it cannot leak content.
package secretfiles

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"sort"
	"strconv"
	"strings"
	"syscall"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
)

// Entry is one config key that names a secret file. Pattern is a dotted path; `[]` after a segment means the value is a
// list and every item is walked (R-AI-4).
type Entry struct {
	Pattern string
	Purpose string
	Default string
	// Kind is the content: hex, wg, token or password (what `dmzctl secret generate --kind` writes, or what `set` expects).
	Kind string
}

// Table is every config key that names a secret file. Keep it in step with the validators (internal/validate) and the
// examples; a new `*_file` key in the schema goes here.
var Table = []Entry{
	{Pattern: "ha.auth_pass_file", Purpose: "VRRP password of the HA pair (at most 8 characters)", Default: "/etc/dmz/ha.secret", Kind: "hex"},
	{Pattern: "ha.sync_key_file", Purpose: "HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret)", Default: "/etc/dmz/ha-sync.key", Kind: "hex"},
	{Pattern: "wan.ipv6.tunnel.update.password_file", Purpose: "password of the 6in4 tunnel broker's update API", Default: "/etc/dmz/he.secret", Kind: "password"},
	{Pattern: "admin.peer.api_token_file", Purpose: "API token (scope apply) of the peer, for config sync", Default: "/etc/dmz/admin/peer.token", Kind: "token"},
	{Pattern: "routing.ospf.areas[].interfaces[].auth.key_file", Purpose: "OSPF authentication key of an interface", Default: "/etc/dmz/ospf.key", Kind: "password"},
}

// Ref is one secret file a document references: Path is the value of the key, Key the dotted path of the key in the
// document (list items with their index, e.g. routing.ospf.areas[0].interfaces[1].auth.key_file).
type Ref struct {
	Path    string
	Key     string
	Purpose string
	Kind    string
}

// KeyNames are the base names of the keys in Table (password_file, auth_pass_file, ...), sorted, for a redaction filter.
func KeyNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range Table {
		segs := strings.Split(e.Pattern, ".")
		base := segs[len(segs)-1]
		if !seen[base] {
			seen[base] = true
			out = append(out, base)
		}
	}
	sort.Strings(out)
	return out
}

// Needed walks a loaded document (config.Parse output) and returns every secret file it references, in Table order and,
// within one entry, in document order. A key that is absent or not a non-empty string is not a reference.
func Needed(doc any) []Ref {
	var out []Ref
	for _, e := range Table {
		walk(doc, strings.Split(e.Pattern, "."), "", e, &out)
	}
	return out
}

func walk(node any, segs []string, key string, e Entry, out *[]Ref) {
	if len(segs) == 0 {
		if s, ok := node.(string); ok && s != "" {
			*out = append(*out, Ref{Path: s, Key: key, Purpose: e.Purpose, Kind: e.Kind})
		}
		return
	}
	m, ok := node.(*config.Map)
	if !ok || m == nil {
		return
	}
	name, list := strings.CutSuffix(segs[0], "[]")
	v, ok := m.Get(name)
	if !ok {
		return
	}
	k := name
	if key != "" {
		k = key + "." + name
	}
	if !list {
		walk(v, segs[1:], k, e, out)
		return
	}
	items, ok := v.([]any)
	if !ok {
		return
	}
	for i, item := range items {
		walk(item, segs[1:], fmt.Sprintf("%s[%d]", k, i), e, out)
	}
}

// Status of a secret file. Only StatusOK is a pass; the others are what `dmzctl secret check` exits 1 for.
const (
	StatusOK         = "ok"
	StatusMissing    = "missing"
	StatusBadMode    = "bad-mode"
	StatusEmpty      = "empty"
	StatusSymlink    = "symlink"
	StatusNotFile    = "not-file"
	StatusUnreadable = "unreadable"
)

// State is the metadata of a secret file: no content. Mode is the permission bits, Size the byte count, Owner the user name
// (or the uid when it has none).
type State struct {
	Status string
	Mode   fs.FileMode
	Size   int64
	Owner  string
}

// Inspect returns the state of the file at path. It uses os.Lstat, so a symlink is reported as StatusSymlink and not
// followed. Group or other bits (Q-SEC-1) make it StatusBadMode; a zero-byte file is StatusEmpty.
func Inspect(path string) State {
	fi, err := os.Lstat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return State{Status: StatusMissing}
		}
		return State{Status: StatusUnreadable}
	}
	st := State{Mode: fi.Mode().Perm(), Size: fi.Size(), Owner: owner(fi)}
	switch {
	case fi.Mode()&fs.ModeSymlink != 0:
		st.Status = StatusSymlink
	case !fi.Mode().IsRegular():
		st.Status = StatusNotFile
	case st.Mode&0o077 != 0:
		st.Status = StatusBadMode
	case st.Size == 0:
		st.Status = StatusEmpty
	default:
		st.Status = StatusOK
	}
	return st
}

// OK reports whether the state passes.
func (s State) OK() bool { return s.Status == StatusOK }

func owner(fi fs.FileInfo) string {
	sys, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return ""
	}
	id := strconv.FormatUint(uint64(sys.Uid), 10)
	if u, err := user.LookupId(id); err == nil {
		return u.Username
	}
	return id
}
