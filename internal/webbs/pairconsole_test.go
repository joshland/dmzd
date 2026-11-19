// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"strings"
	"testing"
	"time"
)

// blockingAsk is the console's ask as dmzd-webbs builds it: it waits on the typed lines and on the context. Nothing is typed in these tests.
func blockingAsk(lines <-chan string) AskFunc {
	return func(ctx context.Context, _ string) (string, bool) {
		select {
		case <-ctx.Done():
			return "", false
		case l, ok := <-lines:
			return l, ok
		}
	}
}

func runDialog(ctx context.Context, p *Pairing, found []Peer, ask AskFunc) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.consoleWith(ctx, found, ask, &strings.Builder{})
	}()
	return done
}

func waitDone(t *testing.T, done <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatalf("%s: the dialog is still blocked (report-22)", what)
	}
}

// R-WEB-40: a dialog blocked in ask ends within a bounded time when its context is cancelled.
func TestConsolePair_RWEB40_CancelledContextEndsABlockedDialog(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	_, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: "x"}}
	ctx, cancel := context.WithCancel(context.Background())
	lines := make(chan string)
	done := runDialog(ctx, a.s.Pairing(), found, blockingAsk(lines))
	time.Sleep(100 * time.Millisecond)
	select {
	case <-done:
		t.Fatal("the dialog ended before anything happened")
	default:
	}
	cancel()
	waitDone(t, done, "context cancelled")
}

// R-WEB-40: a draft saved by the peer ends the dialog with one line saying so, and the saved draft is still there for Run, so the install step follows.
func TestConsolePair_RWEB40_PeerDraftEndsTheDialogAndKeepsTheSave(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	_, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: "x"}}
	var out strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.s.Pairing().consoleWith(context.Background(), found, blockingAsk(make(chan string)), &out)
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := a.s.writeDraftBy([]byte("x: 1\n"), "fw2"); err != nil {
		t.Fatal(err)
	}
	waitDone(t, done, "draft saved by the peer")
	if got := out.String(); !strings.Contains(got, "A draft was saved by fw2; nothing to type here.") || strings.Count(got, "nothing to type here") != 1 {
		t.Fatalf("the dialog's last words: %q", got)
	}
	select {
	case sv := <-a.s.saved:
		if sv.By != "fw2" || sv.Path == "" {
			t.Fatalf("saved = %+v", sv)
		}
	default:
		t.Fatal("the save was lost: Run would not return it and the install step would not be offered")
	}
}

// R-WEB-40: a peer that paired with this node ends the dialog; a dialog started after that says so at once.
func TestConsolePair_RWEB40_PairedFromTheOtherSideEndsTheDialog(t *testing.T) {
	a, aAddr := pairFlow(t, "fw1", "aaaa2222")
	b, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: "x"}}
	var out strings.Builder
	done := make(chan struct{})
	go func() {
		defer close(done)
		a.s.Pairing().consoleWith(context.Background(), found, blockingAsk(make(chan string)), &out)
	}()
	time.Sleep(100 * time.Millisecond)
	if _, err := b.s.Pairing().Connect(context.Background(), aAddr, "aaaa2222"); err != nil {
		t.Fatal(err)
	}
	waitDone(t, done, "paired from the other side")
	if got := out.String(); !strings.Contains(got, "fw2 paired with this node; nothing to type here.") {
		t.Fatalf("the dialog's last words: %q", got)
	}
	out.Reset()
	a.s.Pairing().consoleWith(context.Background(), found, blockingAsk(make(chan string)), &out)
	if !strings.Contains(out.String(), "paired with this node") {
		t.Fatalf("a new dialog: %q", out.String())
	}
}

// R-WEB-40: the node's own code typed a second time ends the dialog with the way out, instead of asking for ever; nothing is sent.
func TestConsolePair_RWEB40_OwnCodeTwiceEndsTheDialog(t *testing.T) {
	a, _ := pairFlow(t, "fw1", "aaaa2222")
	_, bAddr := pairFlow(t, "fw2", "bbbb3333")
	found := []Peer{{Name: "fw2", Addr: bAddr, FP: "x"}}
	var out strings.Builder
	asked := 0
	ask := func(ctx context.Context, p string) (string, bool) {
		asked++
		if asked > 5 {
			t.Fatal("the dialog keeps asking")
		}
		return "aaaa2222", true
	}
	a.s.Pairing().consoleWith(context.Background(), found, ask, &out)
	got := out.String()
	if asked != 2 || !strings.Contains(strings.ToLower(got), "that is this node's own code: type the code shown on the other node, or an empty line to stop") {
		t.Fatalf("asked %d times: %q", asked, got)
	}
}
