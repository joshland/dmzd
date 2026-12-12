// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"debug/elf"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/alerts"
	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
)

// pinRoot is a DMZ_ROOT with the list written; the files it names are real paths of this machine or of the test's directory.
func pinRoot(t *testing.T, list ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"/etc/dmz", "/run/dmz"} {
		if err := os.MkdirAll(paths.RP(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(paths.RP(root, paths.HAPinList), []byte("# the list\n"+strings.Join(list, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

type lockLog struct{ n, bytes int }

func (l *lockLog) lock(b []byte) error { l.n++; l.bytes += len(b); return nil }

func readPinStatus(t *testing.T, root string) PinStatus {
	t.Helper()
	b, err := os.ReadFile(paths.RP(root, paths.HAPinFile))
	if err != nil {
		t.Fatal(err)
	}
	var st PinStatus
	if err := json.Unmarshal(b, &st); err != nil {
		t.Fatal(err)
	}
	return st
}

// R-HA-58 (Q-HA-55 C). TestPin_RHA58_ProgramsInterpretersLibrariesAndTheNamesBetween: a name is found in the scripts' PATH as the shell finds
// it (the directories before it are kept warm), a script brings its interpreter, a dynamic program its loader, its libraries and ld.so.cache
// (ld.so.preload, which a loader looks for and usually does not find, is kept warm), every symbolic link on the way is held, every file is
// mapped and locked once, and the status file says so. Run on this machine's own /bin/sh.
func TestPin_RHA58_ProgramsInterpretersLibrariesAndTheNamesBetween(t *testing.T) {
	shReal, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	ef, err := elf.Open(shReal)
	if err != nil {
		t.Skip("/bin/sh is not ELF")
	}
	libs, _ := ef.ImportedLibraries()
	ef.Close()
	if len(libs) == 0 {
		t.Skip("/bin/sh is static")
	}
	dir := t.TempDir()
	script := filepath.Join(dir, "notify.sh")
	conf := filepath.Join(dir, "conntrackd.conf")
	_ = os.WriteFile(script, []byte("#!/bin/sh\nexit 0\n"), 0o755)
	_ = os.WriteFile(conf, []byte("General {}\n"), 0o644)
	shDir := filepath.Dir(shReal)
	root := pinRoot(t, script, conf, filepath.Base(shReal))
	var l lockLog
	p := &Pinner{Root: root, PATH: []string{"/nonexistent-dmz-pin", shDir}, Lock: l.lock}
	st := p.Pin()
	if len(st.Failed) != 0 {
		t.Fatalf("failures: %+v", st.Failed)
	}
	var files []string
	for f := range p.pinned {
		files = append(files, f)
	}
	want := []string{script, conf, shReal, "/etc/ld.so.cache"}
	for _, f := range []string{"/etc/localtime", "/etc/nsswitch.conf", "/etc/passwd"} { // glibc's own reads (V27: date stalled on /etc/localtime)
		if r, err := filepath.EvalSymlinks(f); err == nil {
			want = append(want, r)
		}
	}
	for _, w := range want {
		if !slices.Contains(files, w) {
			t.Errorf("%s is not pinned: %v", w, files)
		}
	}
	hasLibc, hasLoader := false, false
	for _, f := range files {
		hasLibc = hasLibc || strings.Contains(filepath.Base(f), "libc.so")
		hasLoader = hasLoader || strings.HasPrefix(filepath.Base(f), "ld-")
	}
	if !hasLibc || !hasLoader {
		t.Errorf("libc %v, loader %v: %v", hasLibc, hasLoader, files)
	}
	if fi, err := os.Lstat("/bin"); err == nil && fi.Mode()&os.ModeSymlink != 0 { // a merged /usr: /bin/sh goes through a link
		if _, ok := p.links["/bin"]; !ok {
			t.Errorf("the link /bin is not held: %v", p.links)
		}
	}
	for _, w := range []string{"/nonexistent-dmz-pin/" + filepath.Base(shReal), "/etc/ld.so.preload"} {
		if !slices.Contains(p.warm, w) {
			t.Errorf("%s is not kept warm: %v", w, p.warm)
		}
	}
	if l.n != len(files)-countEmpty(p) {
		t.Errorf("%d locks for %d files", l.n, len(files))
	}
	got := readPinStatus(t, root)
	if got.Files != len(files) || got.Bytes == 0 || got.Warm != len(p.warm) {
		t.Errorf("status %+v", got)
	}
	// a second pass finds the same files and locks nothing again
	n := l.n
	p.Pin()
	if l.n != n {
		t.Errorf("the second pass locked %d files again", l.n-n)
	}
	p.Release()
	if len(p.pinned) != 0 || len(p.links) != 0 {
		t.Errorf("release left %d files, %d links", len(p.pinned), len(p.links))
	}
}

func countEmpty(p *Pinner) int {
	n := 0
	for _, f := range p.pinned {
		if f.size == 0 {
			n++
		}
	}
	return n
}

// R-HA-58. TestPin_RHA58_EveryLibraryALibraryNeeds: the libraries are followed to the end: what each library needs is held too, not only
// what the program names (bash names libreadline, libreadline names libncursesw: V27 stalled in a page fault on libncursesw while only the
// first level was held). Every DT_NEEDED of every held ELF file resolves to a held file.
func TestPin_RHA58_EveryLibraryALibraryNeeds(t *testing.T) {
	shReal, err := filepath.EvalSymlinks("/bin/sh")
	if err != nil {
		t.Skip("no /bin/sh")
	}
	var l lockLog
	p := &Pinner{Root: pinRoot(t, shReal), Lock: l.lock}
	if st := p.Pin(); len(st.Failed) > 0 {
		t.Fatalf("%+v", st.Failed)
	}
	held := map[string]bool{}
	for f := range p.pinned {
		held[filepath.Base(f)] = true
	}
	n := 0
	for f := range p.pinned {
		ef, err := elf.Open(f)
		if err != nil {
			continue
		}
		libs, _ := ef.ImportedLibraries()
		ef.Close()
		for _, lib := range libs {
			n++
			real := p.findLib(lib, nil, elf.ELFCLASS64, elf.EM_X86_64)
			if len(real) == 0 {
				real = p.findLib(lib, nil, elf.ELFCLASS64, elf.EM_AARCH64)
			}
			ok := false
			for _, r := range real {
				rr, _ := filepath.EvalSymlinks(r)
				ok = ok || held[filepath.Base(rr)]
			}
			if !ok {
				t.Errorf("%s needs %s, which is not held", f, lib)
			}
		}
	}
	if n < 2 {
		t.Skipf("/bin/sh needs %d libraries: nothing to follow", n)
	}
}

// R-HA-58. TestPin_RHA58_AReplacedFileIsLockedAnew: a package update replaces a file (a new inode under the same name): the next pass locks the
// new one and lets the old copy go; a file dropped from the list is let go; a missing list lets everything go and removes the status.
func TestPin_RHA58_AReplacedFileIsLockedAnew(t *testing.T) {
	dir := t.TempDir()
	a, b := filepath.Join(dir, "a.conf"), filepath.Join(dir, "b.conf")
	_ = os.WriteFile(a, []byte("one\n"), 0o644)
	_ = os.WriteFile(b, []byte("two\n"), 0o644)
	root := pinRoot(t, a, b)
	var l lockLog
	p := &Pinner{Root: root, Lock: l.lock}
	p.Pin()
	old := p.pinned[a].ino
	tmp := a + ".new"
	_ = os.WriteFile(tmp, []byte("one, updated\n"), 0o644)
	_ = os.Rename(tmp, a)
	_ = os.WriteFile(paths.RP(root, paths.HAPinList), []byte(a+"\n"), 0o644)
	p.Pin()
	if p.pinned[a] == nil || p.pinned[a].ino == old || p.pinned[a].size != int64(len("one, updated\n")) {
		t.Errorf("the replaced file is not locked anew: %+v", p.pinned[a])
	}
	if _, ok := p.pinned[b]; ok {
		t.Error("a file dropped from the list is still held")
	}
	if l.n != 3 {
		t.Errorf("%d locks, want 3 (a, b, the new a)", l.n)
	}
	_ = os.Remove(paths.RP(root, paths.HAPinList))
	p.Pin()
	if len(p.pinned) != 0 {
		t.Error("without a list files are still held")
	}
	if _, err := os.Stat(paths.RP(root, paths.HAPinFile)); !errors.Is(err, os.ErrNotExist) {
		t.Error("without a list the status file stays")
	}
}

// R-HA-58, AL-HA-33. TestPin_RHA58_WhatCannotBeHeldIsReportedAndAlerts: a name in no PATH directory, a missing path and a file the kernel
// refuses to lock are in the status, the rest is held, and the alert engine raises AL-HA-33 naming the first; a status without failures raises
// nothing.
func TestPin_RHA58_WhatCannotBeHeldIsReportedAndAlerts(t *testing.T) {
	dir := t.TempDir()
	ok, refused := filepath.Join(dir, "ok.conf"), filepath.Join(dir, "refused.conf")
	_ = os.WriteFile(ok, []byte("fine\n"), 0o644)
	_ = os.WriteFile(refused, []byte("refused\n"), 0o644)
	root := pinRoot(t, ok, refused, filepath.Join(dir, "missing.sh"), "no-such-program-dmz", "?"+filepath.Join(dir, "UTC0"), "?"+ok)
	p := &Pinner{Root: root, PATH: []string{dir}, Lock: func(b []byte) error {
		if string(b) == "refused\n" {
			return syscall.ENOMEM
		}
		return nil
	}}
	st := p.Pin()
	var failed []string
	for _, f := range st.Failed {
		failed = append(failed, f.Path)
	}
	slices.Sort(failed)
	want := []string{filepath.Join(dir, "missing.sh"), "no-such-program-dmz", refused}
	slices.Sort(want)
	if !slices.Equal(failed, want) || st.Files != 1 {
		t.Fatalf("status %+v", st)
	}
	if !slices.Contains(p.warm, filepath.Join(dir, "UTC0")) { // an optional entry that does not exist is a name kept warm, not a failure
		t.Errorf("the optional missing zone file is not kept warm: %v", p.warm)
	}
	b, _ := os.ReadFile(paths.RP(root, paths.HAPinFile))
	cs := alerts.PinConds(b)
	if len(cs) != 1 || cs[0].ID != "AL-HA-33" || cs[0].Req != "R-HA-58" || !strings.Contains(cs[0].Reason, "3 files") {
		t.Errorf("conditions %+v", cs)
	}
	if cs := alerts.PinConds([]byte(`{"files":40,"bytes":1}`)); len(cs) != 0 {
		t.Errorf("a clean status raised %+v", cs)
	}
}

// R-HA-58. TestPin_RHA58_RealLock: the real mlock holds a small file (an unprivileged test has a few MiB of RLIMIT_MEMLOCK).
func TestPin_RHA58_RealLock(t *testing.T) {
	f := filepath.Join(t.TempDir(), "small")
	_ = os.WriteFile(f, []byte(strings.Repeat("x", 4096)), 0o644)
	root := pinRoot(t, f)
	p := NewPinner(root, nil, nil)
	st := p.Pin()
	defer p.Release()
	if len(st.Failed) > 0 {
		if strings.Contains(st.Failed[0].Error, "operation not permitted") || strings.Contains(st.Failed[0].Error, "cannot allocate memory") {
			t.Skipf("no lockable memory here: %v", st.Failed)
		}
		t.Fatalf("%+v", st.Failed)
	}
	if st.Files != 1 || st.Bytes != 4096 {
		t.Errorf("status %+v", st)
	}
}

// R-HA-58. TestParseLdCache_RHA58: the loader's cache of this machine names libc.so.6 with a path that exists.
func TestParseLdCache_RHA58(t *testing.T) {
	b, err := os.ReadFile("/etc/ld.so.cache")
	if err != nil {
		t.Skip("no ld.so.cache")
	}
	c := ParseLdCache(b)
	if len(c["libc.so.6"]) == 0 {
		t.Fatalf("libc.so.6 not in the cache (%d names)", len(c))
	}
	for _, p := range c["libc.so.6"] {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	if len(ParseLdCache([]byte("garbage"))) != 0 {
		t.Error("garbage parsed")
	}
}

// R-HA-58. TestReadPinList_RHA58: comments and blank lines are skipped.
func TestReadPinList_RHA58(t *testing.T) {
	got := ReadPinList([]byte("# head\n\n/usr/lib/dmz/ha/notify.sh\nawk   # a name\n"))
	if !slices.Equal(got, []string{"/usr/lib/dmz/ha/notify.sh", "awk"}) {
		t.Errorf("%q", got)
	}
}

// R-HA-58 (V27: conntrackd -C waited in the lookup of its control socket, /var/run/conntrackd.ctl through the /var/run link; dmzctl in the
// lookup of the journal marker). TestPin_RHA58_AnOptionalNameIsLookedUpAndItsLinksHeld: a "?" entry that is a socket behind a link is not
// a failure; the link is held, the name is looked up again every second, and only a regular file is locked.
func TestPin_RHA58_AnOptionalNameIsLookedUpAndItsLinksHeld(t *testing.T) {
	dir := t.TempDir()
	run := filepath.Join(dir, "run")
	_ = os.Mkdir(run, 0o755)
	varRun := filepath.Join(dir, "varrun")
	if err := os.Symlink(run, varRun); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("unix", filepath.Join(run, "conntrackd.ctl"))
	if err != nil {
		t.Skip("no unix socket:", err)
	}
	defer ln.Close()
	sock := filepath.Join(varRun, "conntrackd.ctl")
	marker := filepath.Join(dir, "journal.on")
	root := pinRoot(t, "?"+sock, "?"+marker)
	var l lockLog
	p := &Pinner{Root: root, Lock: l.lock}
	st := p.Pin()
	if len(st.Failed) != 0 {
		t.Fatalf("failures: %+v", st.Failed)
	}
	if _, ok := p.links[varRun]; !ok {
		t.Errorf("the link on the socket's path is not held: %v", p.links)
	}
	for _, w := range []string{sock, marker} {
		if !slices.Contains(p.warm, w) {
			t.Errorf("%s is not looked up again: %v", w, p.warm)
		}
	}
	if len(p.pinned) != 0 {
		t.Errorf("a socket or a missing name is locked: %v", p.pinned)
	}
	_ = os.WriteFile(marker, []byte{}, 0o644)
	p.Pin()
	if _, ok := p.pinned[marker]; !ok {
		t.Errorf("an optional regular file that exists is not held: %v", p.pinned)
	}
	p.Release()
}

// R-HA-58 (V27: the failover's dmzctl waited in the lookup of a missing /etc/dmz/node.yml). TestPinExtra_RHA58_TheConfigNamesAreLookedUpWhateverExists:
// with only gateway.yml there, node.yml and dmzd.yml are still names the guard looks up again every second, and gateway.yml is held.
func TestPinExtra_RHA58_TheConfigNamesAreLookedUpWhateverExists(t *testing.T) {
	root := pinRoot(t) // a pin list with no entry of its own
	_ = os.MkdirAll(filepath.Join(root, "etc", "dmz"), 0o755)
	gw := filepath.Join(root, "etc", "dmz", "gateway.yml")
	_ = os.WriteFile(gw, []byte("schema_version: 2\n"), 0o644)
	extra := PinExtra(root, "")
	for _, f := range []string{"node.yml", "dmzd.yml", "gateway.yml"} {
		if !slices.Contains(extra, "?"+filepath.Join(root, "etc", "dmz", f)) {
			t.Errorf("PinExtra does not name %s: %v", f, extra)
		}
	}
	var l lockLog
	p := &Pinner{Root: root, Extra: extra, Lock: l.lock}
	if st := p.Pin(); len(st.Failed) != 0 {
		t.Fatalf("failures: %+v", st.Failed)
	}
	for _, f := range []string{"node.yml", "dmzd.yml"} {
		if !slices.Contains(p.warm, filepath.Join(root, "etc", "dmz", f)) {
			t.Errorf("the missing %s is not looked up again: %v", f, p.warm)
		}
	}
	if _, ok := p.pinned[gw]; !ok {
		t.Errorf("gateway.yml is not held: %v", p.pinned)
	}
	p.Release()
}
