// SPDX-License-Identifier: GPL-2.0-only

// Package restorepoint is the restore points of R-CLI-55 (Q-CLI-15): a copy of gateway.yml, the dmz state and the network files the takeover
// replaces, taken before a change and at every confirm, so that a last known good exists. Secret files are never copied: the manifest names them
// (secrets_needed) and a restore says which must be supplied again. The package knows nothing of the apply engine, so every layer can call it.
package restorepoint

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/config"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/secretfiles"
	"git.ashbyte.com/Firewallers/dmzd/internal/version"
)

// Retention (R-CLI-55): the newest KeepCount points are kept and points older than MaxAge are dropped, except that the newest point whose reason is
// ReasonConfirm (the last good) is never dropped.
const (
	Dir           = paths.StateDir + "/restore"
	KeepCount     = 10
	MaxAge        = 30 * 24 * time.Hour
	ReasonConfirm = "confirm"
	manifestName  = "manifest.json"
)

// Manifest is manifest.json of a point.
type Manifest struct {
	Time          time.Time         `json:"time"`
	Reason        string            `json:"reason"`
	Version       string            `json:"version"`
	Files         map[string]string `json:"files"` // path relative to the root of the box (or extra/NAME) -> sha256 hex
	SecretsNeeded []string          `json:"secrets_needed"`
}

// Point is a point on disk.
type Point struct {
	Name string `json:"name"`
	Manifest
}

// Options of Take. Extra files are stored under extra/NAME (the takeover passes the state of the NetworkManager units).
type Options struct {
	Extra map[string][]byte
}

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(reason string) string {
	s := strings.Trim(slugRe.ReplaceAllString(strings.ToLower(reason), "-"), "-")
	if s == "" {
		s = "point"
	}
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}

func rel(p string) string { return strings.TrimLeft(p, "/") }

// secretName reports whether a state file is a secret by its name (keys and tokens the dmz state keeps).
func secretName(path string) bool {
	switch filepath.Ext(path) {
	case ".key", ".secret", ".token", ".pem":
		return true
	}
	return false
}

func logicalOf(root, p string) string {
	return "/" + strings.TrimLeft(strings.TrimPrefix(p, strings.TrimRight(root, "/")), "/")
}

// Take makes a point of the box below root and prunes. The point is written to a temporary directory and renamed, so a half point is never listed.
func Take(root, reason string, now time.Time, o Options) (*Point, error) {
	base := paths.RP(root, Dir)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return nil, err
	}
	name := now.UTC().Format("20060102T150405Z") + "-" + slug(reason)
	final := filepath.Join(base, name)
	for i := 2; ; i++ {
		_, err := os.Lstat(final)
		if errors.Is(err, os.ErrNotExist) {
			break
		}
		if err != nil { // report-138: only an existing name tries the next one; any other error (a folder this user cannot read) fails the point
			return nil, err
		}
		final = filepath.Join(base, fmt.Sprintf("%s-%d", name, i))
	}
	tmp := final + ".tmp"
	_ = os.RemoveAll(tmp)
	if err := os.Mkdir(tmp, 0o700); err != nil {
		return nil, err
	}
	m := Manifest{Time: now.UTC(), Reason: reason, Version: version.Version, Files: map[string]string{}, SecretsNeeded: []string{}}
	secrets := map[string]bool{}
	fail := func(err error) (*Point, error) { _ = os.RemoveAll(tmp); return nil, err }

	put := func(key string, data []byte) error {
		dst := filepath.Join(tmp, "files", key)
		if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
			return err
		}
		if err := os.WriteFile(dst, data, 0o600); err != nil {
			return err
		}
		sum := sha256.Sum256(data)
		m.Files[key] = hex.EncodeToString(sum[:])
		return nil
	}
	needed := map[string]bool{}
	// R-CFG-58: with the split layout (node.yml beside dmzd.yml) the point holds both files; the secrets it needs come from the merged document.
	cfgFiles := []string{paths.Config}
	if config.SplitLayout(paths.RP(root, SplitMain)) {
		cfgFiles = append(cfgFiles, SplitMain, SplitNode)
	}
	for _, f := range cfgFiles {
		b, err := os.ReadFile(paths.RP(root, f))
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return fail(err)
		}
		if f == paths.Config || f == SplitMain {
			mb := b
			if f == SplitMain {
				if mb, err = config.ReadFile(paths.RP(root, f)); err != nil {
					mb = nil
				}
			}
			if doc, perr := config.Parse(mb); perr == nil {
				for _, r := range secretfiles.Needed(doc) {
					needed[r.Path] = true
					secrets[r.Path] = true
				}
			}
		}
		if err := put(rel(f), b); err != nil {
			return fail(err)
		}
	}
	// the state directories, except the restore directory itself; secrets are listed, not copied
	skipDir := paths.RP(root, Dir)
	werr := filepath.WalkDir(paths.RP(root, paths.StateDir), func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if p == skipDir {
			return fs.SkipDir
		}
		if !d.Type().IsRegular() {
			return nil // directories, links, sockets
		}
		logical := logicalOf(root, p)
		if secretName(p) || needed[logical] {
			secrets[logical] = true
			return nil
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		return put(rel(logical), b)
	})
	if werr != nil {
		return fail(werr)
	}
	// the network files the takeover replaces
	nets, _ := filepath.Glob(paths.RP(root, "/etc/systemd/network/*-dmz-*"))
	for _, p := range nets {
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() {
			continue
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return fail(err)
		}
		if err := put(rel(logicalOf(root, p)), b); err != nil {
			return fail(err)
		}
	}
	for n, b := range o.Extra {
		if err := put("extra/"+filepath.Base(n), b); err != nil {
			return fail(err)
		}
	}
	for s := range secrets {
		m.SecretsNeeded = append(m.SecretsNeeded, s)
	}
	sort.Strings(m.SecretsNeeded)
	mb, _ := json.MarshalIndent(m, "", "  ")
	if err := os.WriteFile(filepath.Join(tmp, manifestName), append(mb, '\n'), 0o600); err != nil {
		return fail(err)
	}
	if err := os.Rename(tmp, final); err != nil {
		return fail(err)
	}
	_, _ = Prune(root, now) // R-CLI-55: after every new point
	return &Point{Name: filepath.Base(final), Manifest: m}, nil
}

// Safe takes a point and never fails the caller (R-CLI-55): a failure is one line on w (nil: stderr).
func Safe(root, reason string, now time.Time, w io.Writer, o Options) {
	if w == nil {
		w = os.Stderr
	}
	if _, err := Take(root, reason, now, o); err != nil {
		fmt.Fprintf(w, "dmzd: could not take the restore point (%s): %s\n", reason, strings.ReplaceAll(err.Error(), "\n", " "))
	}
}

// List returns the points, oldest first.
func List(root string) ([]Point, error) {
	ents, err := os.ReadDir(paths.RP(root, Dir))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []Point
	for _, e := range ents {
		if !e.IsDir() || strings.HasSuffix(e.Name(), ".tmp") {
			continue
		}
		if p, err := read(root, e.Name()); err == nil {
			out = append(out, *p)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if !out[i].Time.Equal(out[j].Time) {
			return out[i].Time.Before(out[j].Time)
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func read(root, name string) (*Point, error) {
	b, err := os.ReadFile(filepath.Join(paths.RP(root, Dir), name, manifestName))
	if err != nil {
		return nil, err
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("restore point %s: %w", name, err)
	}
	return &Point{Name: name, Manifest: m}, nil
}

// Get returns the named point; the name is a plain directory name, never a path.
func Get(root, name string) (*Point, error) {
	if name == "" || name != filepath.Base(name) || name == "." || name == ".." || strings.HasSuffix(name, ".tmp") {
		return nil, fmt.Errorf("%q is not a restore point name (see `dmzctl backup list`)", name)
	}
	p, err := read(root, name)
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no restore point %q (see `dmzctl backup list`)", name)
	}
	return p, err
}

// LastGood is the newest point taken at a confirm, or an error saying there is none.
func LastGood(root string) (*Point, error) {
	ps, err := List(root)
	if err != nil {
		return nil, err
	}
	for i := len(ps) - 1; i >= 0; i-- {
		if ps[i].Reason == ReasonConfirm {
			p := ps[i]
			return &p, nil
		}
	}
	return nil, errors.New("there is no last good point yet: none has been taken at a confirm (see `dmzctl backup list`)")
}

// The two files of the split configuration (R-CFG-58), beside paths.Config.
const (
	SplitMain = "/etc/dmz/" + config.MainFile
	SplitNode = "/etc/dmz/" + config.NodeFile
)

// HasNodeFile is whether the point was taken with the split layout in force (it holds node.yml and dmzd.yml).
func (p *Point) HasNodeFile() bool {
	_, ok := p.Files[rel(SplitNode)]
	return ok
}

// GatewayYML is the configuration the point holds: its node.yml and dmzd.yml merged when it was taken with the split layout (R-CFG-59), else its gateway.yml.
func (p *Point) GatewayYML(root string) ([]byte, error) {
	dir := filepath.Join(paths.RP(root, Dir), p.Name, "files")
	if p.HasNodeFile() {
		nb, err := os.ReadFile(filepath.Join(dir, rel(SplitNode)))
		if err != nil {
			return nil, err
		}
		sb, err := os.ReadFile(filepath.Join(dir, rel(SplitMain)))
		if err != nil {
			return nil, err
		}
		return config.Merge(nb, sb)
	}
	b, err := os.ReadFile(filepath.Join(paths.RP(root, Dir), p.Name, "files", rel(paths.Config)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("restore point %s holds no gateway.yml", p.Name)
	}
	return b, err
}

// Prune applies the retention and returns the names it removed.
func Prune(root string, now time.Time) ([]string, error) {
	ps, err := List(root)
	if err != nil {
		return nil, err
	}
	keepConfirm := ""
	for i := len(ps) - 1; i >= 0; i-- {
		if ps[i].Reason == ReasonConfirm {
			keepConfirm = ps[i].Name
			break
		}
	}
	var removed []string
	for i := range ps {
		newest := len(ps) - 1 - i // 0 for the newest
		if ps[i].Name == keepConfirm || (newest < KeepCount && now.Sub(ps[i].Time) <= MaxAge) {
			continue
		}
		if err := os.RemoveAll(filepath.Join(paths.RP(root, Dir), ps[i].Name)); err != nil {
			return removed, err
		}
		removed = append(removed, ps[i].Name)
	}
	return removed, nil
}
