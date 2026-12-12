// SPDX-License-Identifier: GPL-2.0-only

package halog

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

type fake struct {
	got  [][]Field
	busy bool
}

func (f *fake) Send(fl []Field) error {
	if f.busy {
		return ErrBusy
	}
	f.got = append(f.got, fl)
	return nil
}

func field(fl []Field, k string) string {
	for _, f := range fl {
		if f.K == k {
			return f.V
		}
	}
	return ""
}

func setup(t *testing.T) (*Forwarder, *fake, string) {
	d := t.TempDir()
	p := filepath.Join(d, "keepalived.log")
	s := &fake{}
	return &Forwarder{Path: p, PosPath: p + ".pos", Send: s}, s, p
}

func appendTo(t *testing.T, p, s string) {
	fh, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	fh.WriteString(s)
	fh.Close()
}

// R-HA-56. TestEntry_RHA56_FieldsPerSource: keepalived's console line loses its ctime prefix and is keepalived's; a script line is dmz-ha's;
// both belong to keepalived.service and carry the DMZ_FORWARDED mark a shipper reading the file skips.
func TestEntry_RHA56_FieldsPerSource(t *testing.T) {
	for _, c := range []struct{ line, id, msg, prio string }{
		{"Thu Dec 10 23:04:54 2026: (DMZ) Entering MASTER STATE", "keepalived", "(DMZ) Entering MASTER STATE", "6"},
		{"Thu Dec  1 03:04:54 2026: (DMZ) Entering BACKUP STATE", "keepalived", "(DMZ) Entering BACKUP STATE", "6"},
		{"dmz-ha: VRRP state: MASTER", "dmz-ha", "VRRP state: MASTER", "6"},
		{"dmz-ha: conntrackd -f (flush caches) failed", "dmz-ha", "conntrackd -f (flush caches) failed", "4"},
		{"no time here", "keepalived", "no time here", "6"},
		{"dmz-nat: nat-heal (VRRP MASTER): no conntrack entry leaves the WAN without NAT", "dmz-nat", "nat-heal (VRRP MASTER): no conntrack entry leaves the WAN without NAT", "6"}, // report-129
		{"dmz-shaping: cannot create ifb4wan0", "dmz-shaping", "cannot create ifb4wan0", "4"},
		{"dmz-other: kept whole", "keepalived", "dmz-other: kept whole", "6"},
	} {
		e := Entry(c.line)
		if field(e, "SYSLOG_IDENTIFIER") != c.id || field(e, "MESSAGE") != c.msg || field(e, "PRIORITY") != c.prio {
			t.Errorf("%q: got %v", c.line, e)
		}
		if field(e, "DMZ_FORWARDED") != "1" || field(e, "OBJECT_SYSTEMD_UNIT") != "keepalived.service" {
			t.Errorf("%q: mark or unit missing: %v", c.line, e)
		}
	}
}

// TestAppend_RHA56_OneTaggedLine is report-129: a takeover program's line is appended to the file as "<tag>: <line>", one line however many
// newlines it held, and a file that cannot be opened costs the line, never a wait or a panic.
func TestAppend_RHA56_OneTaggedLine(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keepalived.log")
	Append(p, "dmz-nat", "first")
	Append(p, "dmz-nat", "two\nlines")
	b, err := os.ReadFile(p)
	if err != nil || string(b) != "dmz-nat: first\ndmz-nat: two lines\n" {
		t.Fatalf("file %q %v", b, err)
	}
	Append(filepath.Join(p, "not-a-dir", "x"), "dmz-nat", "lost") // no panic, no wait
}

// R-HA-56. TestForward_RHA56_CopiesWholeLinesOnceAndResumes: whole lines are sent once, a partial line waits for its newline, the place
// survives a restart of the forwarder (the pos file), and a busy journal leaves the line for the next step instead of losing it.
func TestForward_RHA56_CopiesWholeLinesOnceAndResumes(t *testing.T) {
	f, s, p := setup(t)
	if n, err := f.Step(); n != 0 || err != nil {
		t.Fatalf("no file: %d %v", n, err)
	}
	appendTo(t, p, "dmz-ha: one\ndmz-ha: two\ndmz-ha: thr")
	if n, _ := f.Step(); n != 2 {
		t.Fatalf("sent %d, want 2", n)
	}
	appendTo(t, p, "ee\n")
	f2 := &Forwarder{Path: f.Path, PosPath: f.PosPath, Send: s} // a restarted dmzd
	if n, _ := f2.Step(); n != 1 || field(s.got[2], "MESSAGE") != "three" {
		t.Fatalf("after restart: sent %d, last %v", n, s.got[len(s.got)-1])
	}
	appendTo(t, p, "dmz-ha: four\n")
	s.busy = true
	if _, err := f2.Step(); !errors.Is(err, ErrBusy) {
		t.Fatalf("busy journal: err %v", err)
	}
	s.busy = false
	if n, _ := f2.Step(); n != 1 || field(s.got[3], "MESSAGE") != "four" || len(s.got) != 4 {
		t.Fatalf("after busy: sent %d, got %d entries", n, len(s.got))
	}
}

// R-HA-56. TestForward_RHA56_TrimsCopiedFileAndHardCap: a file past the soft cap is truncated in place once copied; past the hard cap it is
// truncated even if the journal took nothing, and the loss is reported when the journal reads again.
func TestForward_RHA56_TrimsCopiedFileAndHardCap(t *testing.T) {
	f, s, p := setup(t)
	line := "dmz-ha: " + strings.Repeat("x", 1000) + "\n"
	appendTo(t, p, strings.Repeat(line, SoftCap/len(line)+1))
	for i := 0; i < 100; i++ {
		f.Step()
	}
	if st, _ := os.Stat(p); st.Size() != 0 {
		t.Fatalf("soft cap: size %d after copying, want 0", st.Size())
	}
	sent := len(s.got)
	s.busy = true
	appendTo(t, p, strings.Repeat(line, HardCap/len(line)+1))
	f.Step()
	if st, _ := os.Stat(p); st.Size() != 0 {
		t.Fatalf("hard cap: size %d, want 0", st.Size())
	}
	s.busy = false
	f.Step()
	if len(s.got) != sent+1 || !strings.Contains(field(s.got[sent], "MESSAGE"), "bytes were trimmed") {
		t.Fatalf("the loss is not reported: %d new entries", len(s.got)-sent)
	}
}

// R-HA-56. TestJournal_RHA56_NeverBlocks: a journal socket nobody reads fills, and Send then returns ErrBusy at once instead of waiting.
func TestJournal_RHA56_NeverBlocks(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "j.sock")
	l, err := net.ListenUnixgram("unixgram", &net.UnixAddr{Name: sock, Net: "unixgram"})
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	j := &Journal{Socket: sock}
	e := Entry("dmz-ha: " + strings.Repeat("y", 4000))
	for i := 0; i < 100000; i++ {
		if err := j.Send(e); err != nil {
			if !errors.Is(err, ErrBusy) {
				t.Fatalf("send %d: %v", i, err)
			}
			return
		}
	}
	t.Fatal("100000 sends to a socket nobody reads all succeeded")
}

// R-HA-56. TestEncode_RHA56_NativeFormat: KEY=value lines; a value with a newline in the binary form (name, newline, 64-bit LE length, value).
func TestEncode_RHA56_NativeFormat(t *testing.T) {
	got := string(Encode([]Field{{"A", "b"}, {"M", "x\ny"}}))
	want := "A=b\nM\n\x03\x00\x00\x00\x00\x00\x00\x00x\ny\n"
	if got != want {
		t.Errorf("got %q want %q", got, want)
	}
}

// R-LOG-14: the file Append creates can be read by Vector, which runs as its own user (Arch: User=vector), as keepalived's own append: does.
func TestAppend_RLOG14_TheFileIsReadableByVector(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keepalived.log")
	old := syscall.Umask(0o022)
	defer syscall.Umask(old)
	Append(p, "dmz-nat", "heal")
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Errorf("mode %o, want 644", fi.Mode().Perm())
	}
}
