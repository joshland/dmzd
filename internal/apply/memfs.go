// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"fmt"
	"io/fs"
	"path"
	"path/filepath"
	"sort"
	"strings"
)

// MemFS is an in-memory FS for tests: directories, files with mode, owner and group, symlinks.
type MemFS struct {
	nodes  map[string]*memNode
	Groups map[string]bool
	seq    int
	// FailWrite makes WriteFile and WriteTemp fail for paths that match (tests of failure handling).
	FailWrite func(path string) bool
	locks     memLocks
}

type memNode struct {
	data   []byte
	mode   uint32
	owner  string
	group  string
	dir    bool
	target string // symlink
	link   bool
}

// NewMemFS returns an empty file system with a root directory.
func NewMemFS() *MemFS {
	m := &MemFS{nodes: map[string]*memNode{"/": {dir: true, mode: 0o755, owner: "root", group: "root"}}, Groups: map[string]bool{}}
	return m
}

func clean(p string) string { return path.Clean("/" + p) }

// ReadSecret is the test double of OSFS.ReadSecret: a symlink is refused.
func (m *MemFS) ReadSecret(p string) ([]byte, Info, error) {
	n, ok := m.nodes[clean(p)]
	if !ok {
		return nil, Info{}, fs.ErrNotExist
	}
	if n.link {
		return nil, Info{}, fmt.Errorf("%s is a symbolic link: refused", p)
	}
	if n.dir {
		return nil, Info{}, fmt.Errorf("%s is not a regular file", p)
	}
	return append([]byte(nil), n.data...), m.inf(n), nil
}

// WriteDurable is WriteFile: the in-memory replace is atomic already; FailWrite still applies.
func (m *MemFS) WriteDurable(p string, data []byte, mode uint32) error {
	return m.WriteFile(p, data, mode)
}

func (m *MemFS) Real(p string) string   { return clean(p) }
func (m *MemFS) HasGroup(n string) bool { return m.Groups[n] }

// Put creates a file (and its directories) for a test.
func (m *MemFS) Put(p string, data string, mode uint32) {
	p = clean(p)
	_ = m.MkdirAll(path.Dir(p))
	m.nodes[p] = &memNode{data: []byte(data), mode: mode, owner: "root", group: "root"}
}

// Content returns a file's content and whether it exists.
func (m *MemFS) Content(p string) (string, bool) {
	n, ok := m.nodes[clean(p)]
	if !ok || n.dir {
		return "", false
	}
	return string(n.data), true
}

// Paths lists every file and symlink path, sorted.
func (m *MemFS) Paths() []string {
	var out []string
	for p, n := range m.nodes {
		if !n.dir {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out
}

func (m *MemFS) ReadFile(p string) ([]byte, error) {
	n, ok := m.resolve(clean(p))
	if !ok || n.dir {
		return nil, fs.ErrNotExist
	}
	return append([]byte(nil), n.data...), nil
}

func (m *MemFS) resolve(p string) (*memNode, bool) {
	for i := 0; i < 8; i++ {
		n, ok := m.nodes[p]
		if !ok {
			return nil, false
		}
		if !n.link {
			return n, true
		}
		t := n.target
		if !strings.HasPrefix(t, "/") {
			t = path.Join(path.Dir(p), t)
		}
		p = clean(t)
	}
	return nil, false
}

func (m *MemFS) inf(n *memNode) Info {
	return Info{Mode: n.mode, Owner: n.owner, Group: n.group, IsDir: n.dir, IsLink: n.link, Size: int64(len(n.data)), LinkTarget: n.target}
}

func (m *MemFS) Lstat(p string) (Info, error) {
	n, ok := m.nodes[clean(p)]
	if !ok {
		return Info{}, fs.ErrNotExist
	}
	return m.inf(n), nil
}

func (m *MemFS) Stat(p string) (Info, error) {
	n, ok := m.resolve(clean(p))
	if !ok {
		return Info{}, fs.ErrNotExist
	}
	return m.inf(n), nil
}

func (m *MemFS) MkdirAll(p string) error {
	p = clean(p)
	for _, d := range parents(p) {
		if n, ok := m.nodes[d]; ok {
			if !n.dir {
				return fmt.Errorf("%s is not a directory", d)
			}
			continue
		}
		m.nodes[d] = &memNode{dir: true, mode: 0o755, owner: "root", group: "root"}
	}
	return nil
}

func parents(p string) []string {
	var out []string
	for cur := p; cur != "/"; cur = path.Dir(cur) {
		out = append([]string{cur}, out...)
	}
	return out
}

func (m *MemFS) MkdirMode(p string, mode uint32) error {
	if err := m.MkdirAll(p); err != nil {
		return err
	}
	m.nodes[clean(p)].mode = mode
	return nil
}

func (m *MemFS) WriteFile(p string, data []byte, mode uint32) error {
	p = clean(p)
	if m.FailWrite != nil && m.FailWrite(p) {
		return fmt.Errorf("write %s: injected failure", p)
	}
	if n, ok := m.nodes[path.Dir(p)]; !ok || !n.dir {
		return fs.ErrNotExist
	}
	owner, group := "root", "root"
	if old, ok := m.nodes[p]; ok && !old.link {
		owner, group = old.owner, old.group
	}
	m.nodes[p] = &memNode{data: append([]byte(nil), data...), mode: mode, owner: owner, group: group}
	return nil
}

func (m *MemFS) WriteTemp(dir string, data []byte, mode uint32) (string, error) {
	m.seq++
	p := clean(path.Join(dir, fmt.Sprintf(".dmz-tmp-%d", m.seq)))
	if m.FailWrite != nil && m.FailWrite(p) {
		return "", fmt.Errorf("write %s: injected failure", p)
	}
	return p, m.WriteFile(p, data, mode)
}

func (m *MemFS) Rename(a, b string) error {
	a, b = clean(a), clean(b)
	n, ok := m.nodes[a]
	if !ok {
		return fs.ErrNotExist
	}
	delete(m.nodes, a)
	m.nodes[b] = n
	return nil
}

func (m *MemFS) Remove(p string) error {
	p = clean(p)
	if _, ok := m.nodes[p]; !ok {
		return fs.ErrNotExist
	}
	delete(m.nodes, p)
	return nil
}

func (m *MemFS) Chown(p, owner, group string) error {
	n, ok := m.nodes[clean(p)]
	if !ok {
		return fs.ErrNotExist
	}
	if owner != "" {
		n.owner = owner
	}
	if group != "" {
		n.group = group
	}
	return nil
}

func (m *MemFS) Chmod(p string, mode uint32) error {
	n, ok := m.resolve(clean(p))
	if !ok {
		return fs.ErrNotExist
	}
	n.mode = mode
	return nil
}

func (m *MemFS) Symlink(target, p string) error {
	p = clean(p)
	if _, ok := m.nodes[p]; ok {
		return fs.ErrExist
	}
	m.nodes[p] = &memNode{link: true, target: target, mode: 0o777, owner: "root", group: "root"}
	return nil
}

func (m *MemFS) Readlink(p string) (string, error) {
	n, ok := m.nodes[clean(p)]
	if !ok || !n.link {
		return "", fs.ErrNotExist
	}
	return n.target, nil
}

func (m *MemFS) Glob(pattern string) ([]string, error) {
	var out []string
	for p := range m.nodes {
		if ok, _ := filepath.Match(pattern, p); ok {
			out = append(out, p)
		}
	}
	sort.Strings(out)
	return out, nil
}

func (m *MemFS) ReadDir(d string) ([]string, error) {
	d = clean(d)
	if n, ok := m.nodes[d]; !ok || !n.dir {
		return nil, fs.ErrNotExist
	}
	var out []string
	for p := range m.nodes {
		if p != d && path.Dir(p) == d {
			out = append(out, path.Base(p))
		}
	}
	sort.Strings(out)
	return out, nil
}
