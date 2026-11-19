// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"os"
	"strings"
	"syscall"
	"testing"
	"time"
)

func recvLine(t *testing.T, c *Console, d time.Duration) (string, bool) {
	t.Helper()
	select {
	case l, ok := <-c.Lines():
		return l, ok
	case <-time.After(d):
		return "", false
	}
}

// R-WEB-39 (report-21): while a hand-off child runs (sudo dmzctl bootstrap, a fix command) the console reads nothing from the terminal, so the child gets the keystrokes
// that are meant for it, even when the console was already waiting for input when the child started.
func TestConsole_RWEB39_PausedConsoleLeavesInputToTheChild(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	c := NewConsole(r, nil)
	defer c.Close()

	w.WriteString("first\n")
	if l, ok := recvLine(t, c, 2*time.Second); !ok || l != "first" {
		t.Fatalf("console line = %q, %v; want first", l, ok)
	}

	time.Sleep(150 * time.Millisecond) // the console is idle and waiting: the state report-21 was in
	c.Pause()

	child := make(chan string, 1)
	go func() { // the child: reads one line from the same terminal
		buf := make([]byte, 64)
		n, _ := syscall.Read(int(r.Fd()), buf)
		child <- string(buf[:n])
	}()
	w.WriteString("y\n") // the answer to "Apply this plan? [y/N]"
	select {
	case got := <-child:
		if strings.TrimSpace(got) != "y" {
			t.Fatalf("child read %q, want y", got)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the child did not get its input: the console took it")
	}
	if l, ok := recvLine(t, c, 300*time.Millisecond); ok {
		t.Fatalf("the paused console delivered %q", l)
	}

	c.Resume()
	w.WriteString("after\n")
	if l, ok := recvLine(t, c, 2*time.Second); !ok || l != "after" {
		t.Fatalf("after Resume: line = %q, %v; want after", l, ok)
	}
}

// R-WEB-39: input already buffered when the console starts (the listen menu read it) is not lost, a partial line is kept until it is finished, and the end of input closes Lines.
func TestConsole_RWEB39_BufferedInputPartialLinesAndEOF(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	c := NewConsole(r, []byte("pre\npart"))
	defer c.Close()
	if l, ok := recvLine(t, c, 2*time.Second); !ok || l != "pre" {
		t.Fatalf("got %q, %v; want pre", l, ok)
	}
	w.WriteString("ial\r\n")
	if l, ok := recvLine(t, c, 2*time.Second); !ok || l != "partial" {
		t.Fatalf("got %q, %v; want partial", l, ok)
	}
	w.Close()
	select {
	case _, ok := <-c.Lines():
		if ok {
			t.Fatal("a line after the end of input")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Lines not closed at the end of input")
	}
}
