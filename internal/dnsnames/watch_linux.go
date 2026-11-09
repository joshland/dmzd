// SPDX-License-Identifier: GPL-2.0-only

//go:build linux

package dnsnames

import (
	"context"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"
)

// Watch (R-DNSN-11) reports changes of the given files with inotify (Q-DNS-6): no polling, no timer. It watches each file's directory, not the file, so a file that is
// replaced by a rename (Kea's lease-file cleanup, an atomic write of leased.json, the keepalived notify script) is still seen. fn gets the path that changed,
// or "" after an overflow of the kernel's queue (some event was lost: re-check everything). It returns when ctx ends.
func Watch(ctx context.Context, paths []string, fn func(path string)) error {
	fd, err := syscall.InotifyInit1(syscall.IN_CLOEXEC | syscall.IN_NONBLOCK)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), "inotify") // a non-blocking descriptor: reads wait in Go's poller
	byDir := map[int32]string{}
	want := map[string]bool{}
	const mask = syscall.IN_MODIFY | syscall.IN_CLOSE_WRITE | syscall.IN_MOVED_TO | syscall.IN_CREATE | syscall.IN_DELETE | syscall.IN_MOVED_FROM
	seen := map[string]bool{}
	for _, p := range paths {
		want[filepath.Clean(p)] = true
		dir := filepath.Dir(filepath.Clean(p))
		if seen[dir] {
			continue
		}
		seen[dir] = true
		wd, err := syscall.InotifyAddWatch(fd, dir, mask)
		if err != nil {
			f.Close()
			return err
		}
		byDir[int32(wd)] = dir
	}
	go func() { <-ctx.Done(); f.Close() }()
	buf := make([]byte, 8192)
	for {
		n, err := f.Read(buf)
		if err != nil {
			f.Close()
			return nil // closed by the context
		}
		for off := 0; off+syscall.SizeofInotifyEvent <= n; {
			ev := (*syscall.InotifyEvent)(unsafe.Pointer(&buf[off]))
			name := ""
			if ev.Len > 0 {
				raw := buf[off+syscall.SizeofInotifyEvent : off+syscall.SizeofInotifyEvent+int(ev.Len)]
				for i, c := range raw {
					if c == 0 {
						raw = raw[:i]
						break
					}
				}
				name = string(raw)
			}
			off += syscall.SizeofInotifyEvent + int(ev.Len)
			if ev.Mask&syscall.IN_Q_OVERFLOW != 0 {
				fn("")
				continue
			}
			if dir, ok := byDir[ev.Wd]; ok && name != "" {
				if full := filepath.Join(dir, name); want[full] {
					fn(full)
				}
			}
		}
	}
}
