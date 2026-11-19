// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Console is the one reader of the terminal for the whole run of dmzd-webbs (the pairing dialog, the fix commands and the install questions take their answers from
// Lines). R-WEB-39 (report-21): it can be paused for the time a child that needs the terminal runs (sudo dmzctl bootstrap, a fix command). It never sits in a blocking
// read: it waits for the descriptor to be readable (select, a short timeout) and reads only when it is not paused, under the same lock Pause takes, so once Pause
// has returned the console reads nothing more and the child gets every keystroke.
type Console struct {
	fd     int
	lines  chan string
	mu     sync.Mutex
	paused bool
	closed bool
	buf    []byte
	eof    bool
}

// NewConsole starts reading f. pre is input that was already read from it (the listen menu's buffer); it is used first.
func NewConsole(f *os.File, pre []byte) *Console {
	c := &Console{fd: int(f.Fd()), lines: make(chan string), buf: append([]byte(nil), pre...)}
	go c.loop()
	return c
}

// Lines delivers the typed lines without their line end; it is closed at the end of input or after Close.
func (c *Console) Lines() <-chan string { return c.lines }

// Pause stops all reading; it returns once no read can happen any more. Resume continues.
func (c *Console) Pause() {
	c.mu.Lock()
	c.paused = true
	c.mu.Unlock()
}

func (c *Console) Resume() {
	c.mu.Lock()
	c.paused = false
	c.mu.Unlock()
}

// Close stops the reader (it does not close the file).
func (c *Console) Close() {
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
}

// step does one short unit of work under the lock: it returns a finished line, or reads what is available, or does nothing. done is true when the console is over.
func (c *Console) step() (line string, have, done bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return "", false, true
	}
	if c.paused {
		return "", false, false
	}
	if i := strings.IndexByte(string(c.buf), '\n'); i >= 0 {
		l := string(c.buf[:i])
		c.buf = c.buf[i+1:]
		return strings.TrimRight(l, "\r"), true, false
	}
	if c.eof {
		if len(c.buf) > 0 {
			l := string(c.buf)
			c.buf = nil
			return strings.TrimRight(l, "\r\n"), true, false
		}
		return "", false, true
	}
	var set syscall.FdSet
	const bits = int(unsafe.Sizeof(set.Bits[0])) * 8
	if c.fd < 0 || c.fd >= len(set.Bits)*bits {
		c.eof = true
		return "", false, false
	}
	set.Bits[c.fd/bits] |= 1 << (uint(c.fd) % uint(bits))
	tv := syscall.NsecToTimeval(int64(30 * time.Millisecond))
	n, err := syscall.Select(c.fd+1, &set, nil, nil, &tv)
	if err != nil && err != syscall.EINTR {
		c.eof = true
		return "", false, false
	}
	if n <= 0 {
		return "", false, false
	}
	p := make([]byte, 4096)
	m, err := syscall.Read(c.fd, p) // readable: does not block
	if m > 0 {
		c.buf = append(c.buf, p[:m]...)
	}
	if m <= 0 && err != syscall.EINTR && err != syscall.EAGAIN {
		c.eof = true
	}
	return "", false, false
}

func (c *Console) loop() {
	defer close(c.lines)
	for {
		l, have, done := c.step()
		if done {
			return
		}
		if have {
			c.lines <- l // not under the lock: a slow consumer must not hold up Pause
			continue
		}
		c.mu.Lock()
		p := c.paused
		c.mu.Unlock()
		if p {
			time.Sleep(20 * time.Millisecond)
		}
	}
}
