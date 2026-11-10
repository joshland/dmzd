// SPDX-License-Identifier: GPL-2.0-only

package apply

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
)

// LockPath is the apply lock (R-APPLY-54): one exclusive flock held for the whole of an apply and of a rollback, by the daemon's Manager and by the
// in-process engine of the CLI alike, so the two exclude each other.
const LockPath = "/run/dmz/apply.lock"

// BusyError is the refusal of an apply, or a rollback without waiting, while another holds the apply lock (R-APPLY-54).
type BusyError struct{}

func (*BusyError) Error() string {
	return "another apply is running (the apply lock is held); wait for it"
}

// Lock takes the exclusive apply lock. With wait false a held lock is a *BusyError. The returned function releases it.
func (o OSFS) Lock(p string, wait bool) (func(), error) {
	real := o.Real(p)
	if err := os.MkdirAll(filepath.Dir(real), 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(real, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	how := syscall.LOCK_EX
	if !wait {
		how |= syscall.LOCK_NB
	}
	for {
		err = syscall.Flock(int(f.Fd()), how)
		if err != syscall.EINTR {
			break
		}
	}
	if err != nil {
		_ = f.Close()
		if err == syscall.EWOULDBLOCK {
			return nil, &BusyError{}
		}
		return nil, fmt.Errorf("cannot lock %s: %w", real, err)
	}
	return func() { _ = f.Close() }, nil // closing the descriptor drops the flock
}

// memLocks are the locks of every MemFS, by file system and path (a test double of flock).
type memLocks struct {
	mu   sync.Mutex
	cond *sync.Cond
	held map[string]bool
}

// Lock is the test double of OSFS.Lock.
func (m *MemFS) Lock(p string, wait bool) (func(), error) {
	l := &m.locks
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.cond == nil {
		l.cond, l.held = sync.NewCond(&l.mu), map[string]bool{}
	}
	p = clean(p)
	for l.held[p] {
		if !wait {
			return nil, &BusyError{}
		}
		l.cond.Wait()
	}
	l.held[p] = true
	return func() {
		l.mu.Lock()
		delete(l.held, p)
		l.cond.Broadcast()
		l.mu.Unlock()
	}, nil
}
