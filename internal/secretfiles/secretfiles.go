// SPDX-License-Identifier: GPL-2.0-only

// Package secretfiles is the one table of config keys that name a secret file (R-AI-4), and the walk and the metadata
// check that use it. Inspect looks at the file with os.Lstat only: it never opens or reads it, so it cannot leak content.
package secretfiles

import (
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	{Pattern: "ha.auth_pass_file", Purpose: "VRRP password of the HA pair (at most 8 characters)", Default: "/etc/dmz/ha/vrrp.secret", Kind: "hex"},
	{Pattern: "ha.sync_key_file", Purpose: "HMAC key of the shared-WAN guard's sync channel (at least 32 bytes; not the VRRP secret)", Default: "/etc/dmz/ha/sync.key", Kind: "hex"},
	{Pattern: "ha.witness_lease.key_file", Purpose: "key of the lease witness (at least 32 bytes; its own key, not the sync key: ha-lease contract 9.7)", Default: "/etc/dmz/ha/witness.key", Kind: "hex"},
	{Pattern: "wan.ipv6.tunnel.update.password_file", Purpose: "password of the 6in4 tunnel broker's update API", Default: "/etc/dmz/he/update.secret", Kind: "password"},
	{Pattern: "admin.peer.api_token_file", Purpose: "API token (scope peer) of the peer, for config sync", Default: "/etc/dmz/peer/api.token", Kind: "token"},
	{Pattern: "routing.ospf.areas[].interfaces[].auth.key_file", Purpose: "OSPF authentication key of an interface", Default: "/etc/dmz/ospf/ospf.key", Kind: "password"},
	{Pattern: "ddns[].secret_file", Purpose: "credentials of a dynamic DNS provider (Route53: ACCESS_KEY_ID:SECRET_ACCESS_KEY on one line; Cloudflare: the API token; the others: docs/admin/DDNS.md)", Default: "/etc/dmz/ddns/route53.secret", Kind: "password"},
	{Pattern: "ipsec.tunnels[].auth.psk_file", Purpose: "pre-shared key of an IPsec tunnel (R-IPSEC-11; the same text on both ends)", Default: "/etc/dmz/ipsec/site.psk", Kind: "password"},
	{Pattern: "ipsec.tunnels[].auth.key", Purpose: "private key (PEM) of an IPsec tunnel with a certificate (R-IPSEC-11)", Default: "/etc/dmz/ipsec/site.key", Kind: "password"},
	{Pattern: KeyDDNSMap, Purpose: "credentials of a dynamic DNS provider, in the map form of ddns (Q-DNS-13)", Default: "/etc/dmz/ddns/route53.secret", Kind: "password"},
}

// The per-kind directories of the secret files (R-SEC-41, Q-SEC-3): every `*_file` key names a file directly inside its
// kind's directory, which the package creates with mode 0700, except DirHA (DirMode).
const (
	DirHA    = "/etc/dmz/ha"
	DirHE    = "/etc/dmz/he"
	DirPeer  = "/etc/dmz/peer"
	DirOSPF  = "/etc/dmz/ospf"
	DirDDNS  = "/etc/dmz/ddns"
	DirIPsec = "/etc/dmz/ipsec" // R-IPSEC-11: the pre-shared keys and private keys of IPsec tunnels
)

// Dirs is every confinement directory.
var Dirs = []string{DirHA, DirHE, DirPeer, DirOSPF, DirDDNS, DirIPsec}

// HADirGroup is the group of DirHA: systemd-networkd runs as the user systemd-network and reads the HA overlay key (/etc/dmz/ha/wgha0.key, mode 0640
// group systemd-network, R-SW-43) there, so it must traverse the directory (R-SEC-41, report-80). Every other file in it stays 0600 root.
const HADirGroup = "systemd-network"

// DirMode is the mode a secret directory is created with (R-SEC-41): 0750 for DirHA (group HADirGroup, so networkd can reach the overlay key), 0700 for
// every other one. dir may carry a root prefix ($DMZ_ROOT/etc/dmz/ha).
func DirMode(dir string) uint32 {
	if d := filepath.Clean(dir); d == DirHA || strings.HasSuffix(d, DirHA) {
		return 0o750
	}
	return 0o700
}

// PrepareDir creates the secret directory dir (a real path) when it is missing, with DirMode; DirHA also gets the group HADirGroup when the host has it
// (as root; an unprivileged run keeps its own group). An existing directory is left as it is: the apply and the package keep DirHA right (R-SEC-41).
func PrepareDir(dir string) error {
	if _, err := os.Stat(dir); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	mode := DirMode(dir)
	if err := os.MkdirAll(dir, os.FileMode(mode)); err != nil {
		return err
	}
	if err := os.Chmod(dir, os.FileMode(mode)); err != nil { // exact, whatever the umask
		return err
	}
	if mode == 0o750 && os.Geteuid() == 0 {
		if g, err := user.LookupGroup(HADirGroup); err == nil {
			if gid, err := strconv.Atoi(g.Gid); err == nil {
				_ = os.Chown(dir, 0, gid)
			}
		}
	}
	return nil
}

// Kind keys of Confine: the Pattern of the Table entry the value belongs to.
const (
	KeyHAAuth   = "ha.auth_pass_file"
	KeyHASync   = "ha.sync_key_file"
	KeyHAWit    = "ha.witness_lease.key_file"
	KeyHE       = "wan.ipv6.tunnel.update.password_file"
	KeyPeer     = "admin.peer.api_token_file"
	KeyOSPFAuth = "routing.ospf.areas[].interfaces[].auth.key_file"
	KeyDDNS     = "ddns[].secret_file"
	KeyDDNSMap  = "ddns.names[].secret_file" // the map form of ddns (Q-DNS-13)
	KeyIPsecPSK = "ipsec.tunnels[].auth.psk_file"
	KeyIPsecKey = "ipsec.tunnels[].auth.key"
)

// perNode are the Table keys whose file belongs to one node of a pair and is never copied to the other (R-SEC-47; owner, 2026-11-29: "per-node
// secrets is a core requirements. Other secrets are common across the units."): the peer's API token is made on the peer. Every other key is common,
// and a new key is common unless it is added here. (The other per-node secrets, the API TLS key, the admin overlay and HA overlay keys and the pair
// key, are named by no config key.)
var perNode = map[string]bool{KeyPeer: true}

// PerNode reports whether the Table key pattern names a per-node secret (R-SEC-47), which `ha add` and `bootstrap --join` never copy.
func PerNode(pattern string) bool { return perNode[pattern] }

// confined is, per Table pattern, the directory its value must lie in.
var confined = map[string]string{KeyHAAuth: DirHA, KeyHASync: DirHA, KeyHAWit: DirHA, KeyHE: DirHE, KeyPeer: DirPeer, KeyOSPFAuth: DirOSPF, KeyDDNS: DirDDNS, KeyDDNSMap: DirDDNS, KeyIPsecPSK: DirIPsec, KeyIPsecKey: DirIPsec}

// fixedNames are the known secrets with a fixed file name (the Table defaults): a key may not name the file that is
// the default of another key, even inside its own directory (R-SEC-41).
var fixedNames = map[string]string{
	DirHA + "/vrrp.secret": KeyHAAuth, DirHA + "/sync.key": KeyHASync, DirHA + "/witness.key": KeyHAWit,
	DirHE + "/update.secret": KeyHE, DirPeer + "/api.token": KeyPeer,
}

var plainName = regexp.MustCompile(`\A[A-Za-z0-9_][A-Za-z0-9._+-]{0,127}\z`)

// Confine reports why path may not be the value of the key with the Table pattern key (R-SEC-41, Q-SEC-3): it must be an
// absolute, cleaned path of a file directly in the key's directory (no subdirectory, no `..`), and not the file of another
// known secret. The empty string is "fine". The text starts after the key name: "must be ...".
func Confine(key, path string) string {
	dir, ok := confined[key]
	if !ok {
		return ""
	}
	if path != "" && path[0] == '/' {
		if clean := filepath.Clean(path); clean != path {
			return "must be a cleaned path (no .., no repeated or trailing slash): " + clean
		}
	}
	if filepath.Dir(path) != dir || filepath.Base(path) == "." || filepath.Base(path) == "/" {
		return "must be a file directly in " + dir + "/ (no subdirectory, no ..)"
	}
	if !plainName.MatchString(filepath.Base(path)) { // R-SEC-57: the path is written into other programs' files
		return "must have a plain file name: letters, digits and . _ - +, not starting with a dot, at most 128 characters"
	}
	if owner, ok := fixedNames[path]; ok && owner != key {
		return "is the file of " + owner + ": a secret file is used by one key only"
	}
	return ""
}

// Ref is one secret file a document references: Path is the value of the key, Key the dotted path of the key in the
// document (list items with their index, e.g. routing.ospf.areas[0].interfaces[1].auth.key_file).
type Ref struct {
	Path    string
	Key     string
	Pattern string // the Table pattern of the entry (the key without list indexes)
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
			*out = append(*out, Ref{Path: s, Key: key, Pattern: e.Pattern, Purpose: e.Purpose, Kind: e.Kind})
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
	// ModTime is the file's modification time (zero when there is no file).
	ModTime time.Time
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
	st := State{Mode: fi.Mode().Perm(), Size: fi.Size(), Owner: owner(fi), ModTime: fi.ModTime().UTC()}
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

// legacyOSPF matches the flat OSPF key name of the layout before Q-SEC-3: /etc/dmz/ospf.<name>.key.
var legacyOSPF = regexp.MustCompile(`^/etc/dmz/ospf\.([^/]+)\.key$`)

// legacy is, per key, the flat file the examples and the first installs used (the layout before R-SEC-41) and where it goes.
var legacy = map[string][2]string{
	KeyHAAuth: {"/etc/dmz/ha.secret", DirHA + "/vrrp.secret"},
	KeyHASync: {"/etc/dmz/ha-sync.key", DirHA + "/sync.key"},
	KeyHE:     {"/etc/dmz/he.secret", DirHE + "/update.secret"},
	KeyPeer:   {"/etc/dmz/admin/peer.token", DirPeer + "/api.token"},
}

// Legacy returns the confined path that replaces path as the value of key (Table pattern), when path is one of the flat
// names of the layout before Q-SEC-3 (R-SEC-41): `dmzctl secret migrate` moves the file there and rewrites the config, and
// `dmzctl doctor` names it. ok is false for any other path, including one that is confined already.
func Legacy(key, path string) (string, bool) {
	if key == KeyOSPFAuth {
		if m := legacyOSPF.FindStringSubmatch(path); m != nil && Confine(key, DirOSPF+"/"+m[1]+".key") == "" {
			return DirOSPF + "/" + m[1] + ".key", true
		}
		return "", false
	}
	if l, ok := legacy[key]; ok && l[0] == path {
		return l[1], true
	}
	return "", false
}

// SizeClass is the coarse size of a secret file for a presence answer (R-API-11): never the exact length. The size counts the
// trailing newline Write adds.
func (s State) SizeClass() string {
	switch {
	case s.Status == StatusMissing || s.Status == StatusUnreadable:
		return "none"
	case s.Size == 0:
		return "empty"
	case s.Size <= 17:
		return "short"
	case s.Size <= 65:
		return "medium"
	}
	return "long"
}

// IsSet reports whether a value has been supplied: a non-empty regular file is there (a too-open mode is still a value, and
// is reported by Status).
func (s State) IsSet() bool { return s.Status == StatusOK || s.Status == StatusBadMode }

// Resolve finds the secret reference a key of the secrets API names (R-API-10): the dotted key of a reference in doc (list items
// with their index), else the Table pattern of a key that is not in a list, with its default file. ok is false for any other key.
func Resolve(doc any, key string) (Ref, bool) {
	for _, r := range Needed(doc) {
		if r.Key == key {
			return r, true
		}
	}
	for _, e := range Table {
		if e.Pattern == key && !strings.Contains(key, "[]") && e.Default != "" {
			return Ref{Path: e.Default, Key: e.Pattern, Pattern: e.Pattern, Purpose: e.Purpose, Kind: e.Kind}, true
		}
	}
	return Ref{}, false
}

// Presence is whether a secret file has a value, as the secrets API (GET /v1/secrets, R-API-11) and `dmzctl secret check` (R-AI-8) both answer it. It holds no
// content, exact size, hash, owner or mode.
type Presence struct {
	Key       string `json:"key"`
	Path      string `json:"path"`
	Kind      string `json:"kind"`
	Purpose   string `json:"purpose"`
	Set       bool   `json:"set"`
	Status    string `json:"status"`
	SizeClass string `json:"size_class"`
	MTime     string `json:"mtime,omitempty"`
}

// PresenceOf is the Presence of ref, whose file is at real (the path below $DMZ_ROOT).
func PresenceOf(ref Ref, real string) Presence {
	return PresenceFromState(ref, Inspect(real))
}

// PresenceFromState builds the Presence of ref from a state already taken.
func PresenceFromState(ref Ref, st State) Presence {
	p := Presence{Key: ref.Key, Path: ref.Path, Kind: ref.Kind, Purpose: ref.Purpose, Set: st.IsSet(), Status: st.Status, SizeClass: st.SizeClass()}
	if !st.ModTime.IsZero() {
		p.MTime = st.ModTime.Format(time.RFC3339)
	}
	return p
}
