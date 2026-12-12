// SPDX-License-Identifier: GPL-2.0-only

// Package halog copies the HA log file into the journal without ever waiting for it (R-HA-56, Q-HA-53). keepalived writes its console log, and
// the HA scripts their lines, to a file on tmpfs (paths.HALogFile), so no step of a failover blocks on journald; dmzd's daemon runs a Forwarder
// that sends each new line to journald's native socket, non-blocking, marked DMZ_FORWARDED=1 so that a shipper reading the file itself skips the
// copy. A journald that does not read costs the forwarder a retry, never keepalived a step; the file is trimmed in place once it is copied, and
// past a hard cap whether copied or not.
package halog

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

const (
	// SoftCap: a file at least this big is truncated once every line in it has been copied.
	SoftCap = 4 << 20
	// HardCap: a file at least this big is truncated even if the journal has not taken it (journald stuck); the loss is reported.
	HardCap = 16 << 20
	// maxBatch bounds the bytes read in one step.
	maxBatch = 256 << 10
	// JournalSocket is journald's native protocol socket.
	JournalSocket = "/run/systemd/journal/socket"
)

// Sender delivers one journal entry; it must not block. ErrBusy means "not now, try again later" (the socket's queue is full).
type Sender interface {
	Send(fields []Field) error
}

// ErrBusy is returned by a Sender whose receiver is not reading.
var ErrBusy = errors.New("journal busy")

// Field is one journal field.
type Field struct{ K, V string }

// Forwarder copies Path into the journal through Send, remembering its place in PosPath.
type Forwarder struct {
	Path, PosPath string
	Send          Sender
	pos           int64
	loaded        bool
	lost          int64 // bytes truncated before they were copied, not yet reported
}

// keepalived's console line starts with ctime and ": " (keepalived 2.4: "Thu Dec 10 23:04:51 2026: (DMZ) Entering MASTER STATE").
var kaTime = regexp.MustCompile(`^[A-Z][a-z]{2} [A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} [0-9]{4}: `)

// ScriptTag is the prefix the HA scripts write before their lines (R-HA-9): the journal identifier they had with logger.
const ScriptTag = "dmz-ha: "

// Tags are the identifiers a line of the file may start with ("<tag>: "): the HA scripts' dmz-ha, the takeover's NAT heal (dmz-nat, R-NAT-9) and
// WAN shaping's role step (dmz-shaping, R-HA-40). Each had its own journal identifier with logger, and keeps it (report-129).
var Tags = []string{"dmz-ha", "dmz-nat", "dmz-shaping"}

// Append writes one line, "<tag>: <line>", to the file at path without waiting: the takeover's programs log through it, never through the
// journal (R-HA-56). Errors are ignored: a line that cannot be written is lost, a step that waits is worse. A file it creates is 0644, as keepalived's
// StandardOutput=append: makes it: Vector, which runs as its own user, reads it directly (R-LOG-14, bed V29).
func Append(path, tag, line string) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|syscall.O_NONBLOCK, 0o644)
	if err != nil {
		return
	}
	_, _ = f.WriteString(tag + ": " + strings.ReplaceAll(line, "\n", " ") + "\n")
	_ = f.Close()
}

// Entry turns one line of the file into the journal fields: the identifier keepalived or dmz-ha, the unit it belongs to (journalctl -u
// keepalived finds it: OBJECT_SYSTEMD_UNIT from a root sender), and the DMZ_FORWARDED mark.
func Entry(line string) []Field {
	id := "keepalived"
	msg := line
	if t, rest, ok := cutTag(line); ok {
		id, msg = t, rest
	} else if loc := kaTime.FindStringIndex(line); loc != nil {
		msg = line[loc[1]:]
	}
	prio := "6"
	if strings.Contains(msg, "failed") || strings.Contains(msg, "cannot") {
		prio = "4"
	}
	return []Field{{"MESSAGE", msg}, {"PRIORITY", prio}, {"SYSLOG_IDENTIFIER", id}, {"OBJECT_SYSTEMD_UNIT", "keepalived.service"}, {"DMZ_FORWARDED", "1"}}
}

func cutTag(line string) (tag, rest string, ok bool) {
	for _, t := range Tags {
		if rest, ok := strings.CutPrefix(line, t+": "); ok {
			return t, rest, true
		}
	}
	return "", line, false
}

func (f *Forwarder) load() {
	if f.loaded {
		return
	}
	f.loaded = true
	if b, err := os.ReadFile(f.PosPath); err == nil {
		if n, err := strconv.ParseInt(strings.TrimSpace(string(b)), 10, 64); err == nil && n >= 0 {
			f.pos = n
		}
	}
}

func (f *Forwarder) save() {
	tmp := f.PosPath + ".tmp"
	if os.WriteFile(tmp, []byte(strconv.FormatInt(f.pos, 10)+"\n"), 0o600) == nil {
		_ = os.Rename(tmp, f.PosPath)
	}
}

// Step copies what it can and trims the file. It returns the number of lines sent. A missing file is no error (no HA, or keepalived not
// started yet).
func (f *Forwarder) Step() (int, error) {
	f.load()
	fh, err := os.OpenFile(f.Path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	defer fh.Close()
	st, err := fh.Stat()
	if err != nil {
		return 0, err
	}
	size := st.Size()
	start := f.pos
	if size < f.pos { // truncated by someone else, or a new file
		f.pos = 0
	}
	sent := 0
	if f.lost > 0 {
		if f.Send.Send(lostEntry(f.lost)) == nil {
			f.lost = 0
		}
	}
	busy := false
	if size > f.pos {
		buf := make([]byte, min(size-f.pos, maxBatch))
		n, err := fh.ReadAt(buf, f.pos)
		if err != nil && !errors.Is(err, io.EOF) {
			return 0, err
		}
		buf = buf[:n]
		for {
			i := bytes.IndexByte(buf, '\n')
			if i < 0 {
				// a partial last line waits for its newline, unless it alone fills the batch
				if len(buf) == maxBatch {
					i = len(buf)
				} else {
					break
				}
			}
			line := strings.TrimRight(string(buf[:i]), "\r")
			if line != "" {
				if err := f.Send.Send(Entry(line)); err != nil {
					busy = true
					break
				}
				sent++
			}
			f.pos += int64(min(i+1, len(buf)))
			buf = buf[min(i+1, len(buf)):]
			if len(buf) == 0 {
				break
			}
		}
	}
	// a line written since the Stat would be cut unread: trim only a file that has not grown
	if st2, err := fh.Stat(); err == nil && st2.Size() != size {
		size = -1
	}
	switch {
	case size < 0:
	case f.pos >= size && size >= SoftCap:
		if fh.Truncate(0) == nil {
			f.pos = 0
		}
	case size >= HardCap:
		if fh.Truncate(0) == nil {
			f.lost += size - f.pos
			f.pos = 0
		}
	}
	if f.pos != start {
		f.save()
	}
	if busy {
		return sent, ErrBusy
	}
	return sent, nil
}

func lostEntry(n int64) []Field {
	return []Field{{"MESSAGE", fmt.Sprintf("keepalived log: %d bytes were trimmed before the journal took them (the journal was not reading; the file's reader, if any, had them)", n)},
		{"PRIORITY", "4"}, {"SYSLOG_IDENTIFIER", "dmz-ha"}, {"OBJECT_SYSTEMD_UNIT", "keepalived.service"}}
}

// Journal is a Sender to journald's native socket that never blocks: a full queue is ErrBusy.
type Journal struct {
	Socket string // default JournalSocket
	fd     int
	open   bool
}

// Send encodes the fields in the native protocol (a field whose value has a newline in the binary form) and sends them without waiting.
func (j *Journal) Send(fields []Field) error {
	if !j.open {
		fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_NONBLOCK|syscall.SOCK_CLOEXEC, 0)
		if err != nil {
			return err
		}
		j.fd, j.open = fd, true
	}
	sock := j.Socket
	if sock == "" {
		sock = JournalSocket
	}
	err := syscall.Sendto(j.fd, Encode(fields), 0, &syscall.SockaddrUnix{Name: sock})
	if errors.Is(err, syscall.EAGAIN) || errors.Is(err, syscall.ENOBUFS) {
		return ErrBusy
	}
	return err
}

// Encode is journald's native format.
func Encode(fields []Field) []byte {
	var b bytes.Buffer
	for _, f := range fields {
		if strings.ContainsRune(f.V, '\n') {
			b.WriteString(f.K)
			b.WriteByte('\n')
			var l [8]byte
			n := uint64(len(f.V))
			for i := range 8 {
				l[i] = byte(n >> (8 * i))
			}
			b.Write(l[:])
			b.WriteString(f.V)
			b.WriteByte('\n')
			continue
		}
		b.WriteString(f.K)
		b.WriteByte('=')
		b.WriteString(f.V)
		b.WriteByte('\n')
	}
	return b.Bytes()
}
