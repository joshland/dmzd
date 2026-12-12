// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"bufio"
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// R-HA-58 (Q-HA-55 C): the guard keeps every file a VRRP transition runs in memory, so that notify.sh and what it starts run with a cold page
// cache and a hung disk (tests/vm V27). The renderer lists the scripts, the programs they start (a name is found in the scripts' PATH, as the shell
// finds it) and the files those read (paths.HAPinList); the guard adds each script's interpreter and each program's ELF loader and libraries, maps
// every file and locks it (mlock). A path the scripts reach through a symbolic link (/bin/sh, /usr/sbin on a merged /usr, a library's soname) is
// held open (O_PATH) so the link stays in the kernel's name cache; a name a lookup does not find (the PATH entries before the program, the
// loader's /etc/ld.so.preload) cannot be held, so it is looked up again every second and stays cached; so is each held link's text. Every minute, and at a reload, the list is
// resolved again: a file a package update replaced is locked anew and the old copy let go. A file that cannot be found or locked is in the status
// file (paths.HAPinFile) and raises AL-HA-33.

// PinWarmEvery and PinRescanEvery are the two loops' periods.
const (
	PinWarmEvery   = time.Second
	PinRescanEvery = time.Minute
)

// PinStatus is paths.HAPinFile.
type PinStatus struct {
	At     int64        `json:"at"`
	Files  int          `json:"files"`
	Bytes  int64        `json:"bytes"`
	Links  int          `json:"links"`
	Warm   int          `json:"warm"`
	Failed []PinFailure `json:"failed,omitempty"`
}

// PinFailure is one file the guard could not find or lock.
type PinFailure struct {
	Path  string `json:"path"`
	Error string `json:"error"`
}

type pinnedFile struct {
	dev, ino uint64
	data     []byte
	size     int64
}

type fileID struct{ dev, ino uint64 }

// Pinner holds the failover's files in memory.
type Pinner struct {
	Root  string             // DMZ_ROOT for the list and the status file
	Extra []string           // files the guard adds: the configuration dmzctl reads on the heal
	PATH  []string           // the scripts' PATH (paths.HAScriptPATH)
	Lock  func([]byte) error // mlock; a test replaces it
	Log   func(string)

	pinned map[string]*pinnedFile // by real path
	links  map[string]*os.File    // symlinks on the way, held by an O_PATH descriptor
	warm   []string
	deps   map[fileID][]string // the interpreter and libraries of a file already read
	cache  map[string][]string // ld.so.cache: soname -> paths
	status PinStatus
	failed string // the last failure list logged, so the log says a change once
}

// NewPinner is the guard's pinner with the real mlock.
func NewPinner(root string, extra []string, logf func(string)) *Pinner {
	return &Pinner{Root: root, Extra: extra, PATH: strings.Split(paths.HAScriptPATH, ":"), Lock: syscall.Mlock, Log: logf}
}

// ReadPinList reads the renderer's list: one absolute path or program name a line; # starts a comment.
func ReadPinList(b []byte) []string {
	var out []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		l := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(l, '#'); i >= 0 {
			l = strings.TrimSpace(l[:i])
		}
		if l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Pin resolves the list and locks every file it names, keeping what is still the same file and letting go of what is gone. It returns the
// status it wrote. A missing list is a node without pinning: everything is let go and no status is written.
func (p *Pinner) Pin() PinStatus {
	b, err := os.ReadFile(paths.RP(p.Root, paths.HAPinList))
	if err != nil {
		p.release(nil)
		_ = os.Remove(paths.RP(p.Root, paths.HAPinFile))
		return PinStatus{}
	}
	if p.pinned == nil {
		p.pinned, p.links, p.deps = map[string]*pinnedFile{}, map[string]*os.File{}, map[fileID][]string{}
	}
	p.cache = nil
	st := PinStatus{At: time.Now().Unix()}
	seen := map[string]bool{}
	seenLink := map[string]bool{}
	var warm []string
	fail := func(path string, err error) {
		st.Failed = append(st.Failed, PinFailure{Path: path, Error: err.Error()})
	}
	var visit func(path string, depth int)
	visit = func(path string, depth int) {
		real, err := p.resolve(path, seenLink, 0)
		if err != nil {
			fail(path, err)
			return
		}
		if seen[real] {
			return
		}
		seen[real] = true
		pf, err := p.pin(real)
		if err != nil {
			fail(real, err)
			return
		}
		if depth > 8 {
			return
		}
		id := fileID{pf.dev, pf.ino}
		deps, ok := p.deps[id]
		if !ok {
			deps, err = p.depsOf(real)
			if err != nil {
				fail(real, err)
			}
			p.deps[id] = deps
		}
		for _, d := range deps {
			if d == loaderMarker {
				for _, f := range loaderFiles {
					if _, err := os.Stat(f); err != nil {
						warm = append(warm, f) // not there: looked up, and not found, at every run
						continue
					}
					visit(f, depth+1)
				}
				warm = append(warm, "/etc/ld.so.preload")
				continue
			}
			visit(d, depth+1)
		}
	}
	for _, e := range append(ReadPinList(b), p.Extra...) {
		if opt, ok := strings.CutPrefix(e, "?"); ok { // a name the scripts look up that may not exist or not be a file (the zone file of the
			// failover's TZ, the journal marker, conntrackd's socket): looked up again every second, its links held, and held itself when it
			// is a regular file
			warm = append(warm, opt)
			if _, err := p.resolve(opt, seenLink, 0); err == nil {
				if fi, err := os.Stat(opt); err == nil && fi.Mode().IsRegular() {
					visit(opt, 0)
				}
			}
			continue
		}
		if strings.HasPrefix(e, "/") {
			visit(e, 0)
			continue
		}
		found := false
		for _, dir := range p.PATH { // as the shell looks it up: every miss before the hit is a name to keep cached
			c := filepath.Join(dir, e)
			if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
				visit(c, 0)
				found = true
				break
			}
			warm = append(warm, c)
		}
		if !found {
			fail(e, fmt.Errorf("not found in %s", strings.Join(p.PATH, ":")))
		}
	}
	p.release(seen)
	for l, f := range p.links {
		if !seenLink[l] {
			_ = f.Close()
			delete(p.links, l)
		}
	}
	slices.Sort(warm)
	p.warm = slices.Compact(warm)
	for _, pf := range p.pinned {
		st.Files++
		st.Bytes += pf.size
	}
	st.Links, st.Warm = len(p.links), len(p.warm)
	p.status = st
	p.write(st)
	if f := fmt.Sprint(st.Failed); f != p.failed && p.Log != nil {
		p.failed = f
		if len(st.Failed) > 0 {
			p.Log(fmt.Sprintf("pin: %d failover files are not held in memory (first: %s: %s); %d files, %d MiB held (R-HA-58)", len(st.Failed), st.Failed[0].Path, st.Failed[0].Error, st.Files, st.Bytes>>20))
		} else {
			p.Log(fmt.Sprintf("pin: %d failover files held in memory, %d MiB (R-HA-58)", st.Files, st.Bytes>>20))
		}
	}
	return st
}

// Warm looks up again every name the scripts look up and do not find, and reads every held link's text, so the kernel keeps both cached. A
// held link keeps its inode, not its text: on btrfs (and ext4 past 60 bytes) the text is a page that a cache drop takes (V27: date stalled
// following /etc/localtime).
func (p *Pinner) Warm() {
	for _, w := range p.warm {
		_, _ = os.Lstat(w)
	}
	for l := range p.links {
		_, _ = os.Readlink(l)
	}
}

// Release lets every file go (the guard's stop).
func (p *Pinner) Release() {
	p.release(nil)
	for l, f := range p.links {
		_ = f.Close()
		delete(p.links, l)
	}
}

func (p *Pinner) release(keep map[string]bool) {
	for path, pf := range p.pinned {
		if keep[path] {
			continue
		}
		if pf.data != nil {
			_ = syscall.Munmap(pf.data)
		}
		delete(p.pinned, path)
	}
}

func (p *Pinner) write(st PinStatus) {
	b, _ := json.Marshal(st)
	f := paths.RP(p.Root, paths.HAPinFile)
	tmp := f + ".tmp"
	if os.WriteFile(tmp, append(b, '\n'), 0o644) == nil {
		_ = os.Rename(tmp, f)
	}
}

// resolve follows path to the file it names, holding every symbolic link on the way open (O_PATH, not followed) so its name stays cached.
func (p *Pinner) resolve(path string, seenLink map[string]bool, depth int) (string, error) {
	if depth > 40 {
		return "", errors.New("too many levels of symbolic links")
	}
	parts := strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
	cur := "/"
	for i, part := range parts {
		next := filepath.Join(cur, part)
		fi, err := os.Lstat(next)
		if err != nil {
			return "", err
		}
		if fi.Mode()&os.ModeSymlink == 0 {
			cur = next
			continue
		}
		seenLink[next] = true
		if _, ok := p.links[next]; !ok {
			fd, err := syscall.Open(next, oPath|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
			if err == nil {
				p.links[next] = os.NewFile(uintptr(fd), next)
			}
		}
		t, err := os.Readlink(next)
		if err != nil {
			return "", err
		}
		if !filepath.IsAbs(t) {
			t = filepath.Join(cur, t)
		}
		return p.resolve(filepath.Join(append([]string{t}, parts[i+1:]...)...), seenLink, depth+1)
	}
	return cur, nil
}

// pin maps and locks the file at real (no link), or keeps the mapping it has when it is still the same file.
func (p *Pinner) pin(real string) (*pinnedFile, error) {
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	sys, _ := fi.Sys().(*syscall.Stat_t)
	if sys == nil {
		return nil, errors.New("no inode")
	}
	if !fi.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	if fi.Size() > 0 { // relatime: an exec updates the access time once it is a day old, and that update waits on the file system's journal, which
		// waits on a hung disk. A read now, while the disk works, makes the update here instead (a mapped page's access does not count).
		_, _ = f.ReadAt(make([]byte, 1), 0)
	}
	if old := p.pinned[real]; old != nil {
		if old.dev == sys.Dev && old.ino == sys.Ino && old.size == fi.Size() {
			return old, nil
		}
		if old.data != nil {
			_ = syscall.Munmap(old.data)
		}
		delete(p.pinned, real)
	}
	pf := &pinnedFile{dev: sys.Dev, ino: sys.Ino, size: fi.Size()}
	if fi.Size() > 0 { // the mapping keeps the file (and its name) referenced after the descriptor is closed
		data, err := syscall.Mmap(int(f.Fd()), 0, int(fi.Size()), syscall.PROT_READ, syscall.MAP_SHARED)
		if err != nil {
			return nil, fmt.Errorf("mmap: %w", err)
		}
		if err := p.Lock(data); err != nil {
			_ = syscall.Munmap(data)
			return nil, fmt.Errorf("mlock: %w", err)
		}
		pf.data = data
	}
	p.pinned[real] = pf
	return pf, nil
}

// oPath is O_PATH (Linux's asm-generic value, x86-64 and arm64): the syscall package does not name it, and golang.org/x/sys is not a direct
// dependency for one constant.
const oPath = 0x200000

// loaderFiles are what glibc itself reads while a dynamic program runs: the loader's cache, the time zone (date: V27 stalled in date +%s
// opening /etc/localtime on the hung disk), and the name service files (bash looks up the user when HOME is not set, as under keepalived).
var loaderFiles = []string{"/etc/ld.so.cache", "/etc/localtime", "/etc/nsswitch.conf", "/etc/passwd", "/etc/group"}

// loaderMarker in a file's dependencies stands for the dynamic loader's own files (ld.so.cache, and ld.so.preload looked up).
const loaderMarker = "\x00loader"

// depsOf is what running the file needs besides itself: a script's interpreter, a dynamic ELF program's loader and libraries.
func (p *Pinner) depsOf(real string) ([]string, error) {
	f, err := os.Open(real)
	if err != nil {
		return nil, err
	}
	head := make([]byte, 256)
	n, _ := f.Read(head)
	_ = f.Close()
	head = head[:n]
	if bytes.HasPrefix(head, []byte("#!")) {
		line, _, _ := bytes.Cut(head[2:], []byte("\n"))
		fs := strings.Fields(string(line))
		if len(fs) == 0 {
			return nil, nil
		}
		return []string{fs[0]}, nil
	}
	if !bytes.HasPrefix(head, []byte(elf.ELFMAG)) {
		return nil, nil // data (a configuration file)
	}
	ef, err := elf.Open(real)
	if err != nil {
		return nil, err
	}
	defer ef.Close()
	var out []string
	for _, pr := range ef.Progs {
		if pr.Type == elf.PT_INTERP {
			b := make([]byte, pr.Filesz)
			if _, err := pr.ReadAt(b, 0); err == nil {
				out = append(out, strings.TrimRight(string(b), "\x00"), loaderMarker)
			}
		}
	}
	libs, _ := ef.ImportedLibraries() // a shared library has no PT_INTERP but needs its own libraries (libreadline: libncursesw, V27); a static
	// program (dmzctl, a Go program) has neither
	var run []string
	for _, tag := range []elf.DynTag{elf.DT_RUNPATH, elf.DT_RPATH} {
		if v, err := ef.DynString(tag); err == nil {
			for _, s := range v {
				for _, d := range strings.Split(s, ":") {
					run = append(run, strings.ReplaceAll(strings.ReplaceAll(d, "${ORIGIN}", filepath.Dir(real)), "$ORIGIN", filepath.Dir(real)))
				}
			}
		}
	}
	var errs []string
	for _, l := range libs {
		got := p.findLib(l, run, ef.Class, ef.Machine)
		if len(got) == 0 {
			errs = append(errs, l)
			continue
		}
		out = append(out, got...)
	}
	if len(errs) > 0 {
		return out, fmt.Errorf("libraries not found: %s", strings.Join(errs, ", "))
	}
	return out, nil
}

// libDirs are the loader's default directories, after the cache.
var libDirs = []string{"/lib64", "/usr/lib64", "/lib", "/usr/lib", "/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib/aarch64-linux-gnu", "/usr/lib/aarch64-linux-gnu"}

// findLib is where the loader finds soname: the program's run path, every matching entry of ld.so.cache (a glibc-hwcaps copy included: the
// loader may pick it), the default directories. Only a file of the program's class and machine counts.
func (p *Pinner) findLib(soname string, run []string, class elf.Class, mach elf.Machine) []string {
	match := func(path string) bool {
		ef, err := elf.Open(path)
		if err != nil {
			return false
		}
		defer ef.Close()
		return ef.Class == class && ef.Machine == mach
	}
	for _, d := range run {
		if c := filepath.Join(d, soname); match(c) {
			return []string{c}
		}
	}
	if p.cache == nil {
		p.cache = map[string][]string{}
		if b, err := os.ReadFile("/etc/ld.so.cache"); err == nil {
			p.cache = ParseLdCache(b)
		}
	}
	var out []string
	for _, c := range p.cache[soname] {
		if match(c) {
			out = append(out, c)
		}
	}
	if len(out) > 0 {
		return out
	}
	for _, d := range libDirs {
		if c := filepath.Join(d, soname); match(c) {
			return []string{c}
		}
	}
	return nil
}

// ParseLdCache reads glibc's ld.so.cache (the "glibc-ld.so.cache1.1" format, alone or after the old one): soname -> the paths it lists, in
// its order.
func ParseLdCache(b []byte) map[string][]string {
	out := map[string][]string{}
	const magic = "glibc-ld.so.cache1.1"
	base := bytes.Index(b, []byte(magic))
	if base < 0 || len(b) < base+48 {
		return out
	}
	h := b[base:]
	le := binary.LittleEndian
	n := int(le.Uint32(h[20:]))
	str := func(off uint32) string {
		if int(off) >= len(h) {
			return ""
		}
		s := h[off:]
		if i := bytes.IndexByte(s, 0); i >= 0 {
			return string(s[:i])
		}
		return ""
	}
	for i := 0; i < n; i++ {
		e := 48 + i*24
		if e+24 > len(h) {
			break
		}
		k, v := str(le.Uint32(h[e+4:])), str(le.Uint32(h[e+8:]))
		if k != "" && strings.HasPrefix(v, "/") {
			out[k] = append(out[k], v)
		}
	}
	return out
}

// PinExtra is what the guard adds to the renderer's list: the configuration the takeover's dmzctl reads (R-NAT-9's heal loads it), node.yml
// beside it when the split layout is in force.
func PinExtra(root, config string) []string {
	out := []string{paths.ConfigPath(root, config)}
	// every dmzctl run looks up the configuration's names, whichever layout is in force (config.Load, paths.ConfigPath): node.yml, dmzd.yml,
	// gateway.yml. A missing one is a name to look up again every second (V27: nat-heal waited in the lookup of a missing node.yml).
	for _, f := range []string{"/etc/dmz/node.yml", "/etc/dmz/dmzd.yml", paths.Config} {
		out = append(out, "?"+paths.RP(root, f))
	}
	return out
}


// Loop pins at once, then looks up the uncached names every PinWarmEvery and resolves the list again every PinRescanEvery and at each receive
// on again (a reload). When stop closes everything is let go.
func (p *Pinner) Loop(stop <-chan struct{}, again <-chan struct{}) {
	p.Pin()
	warm := time.NewTicker(PinWarmEvery)
	rescan := time.NewTicker(PinRescanEvery)
	defer warm.Stop()
	defer rescan.Stop()
	for {
		select {
		case <-stop:
			p.Release()
			return
		case <-warm.C:
			p.Warm()
		case <-rescan.C:
			p.Pin()
		case <-again:
			p.Pin()
		}
	}
}
