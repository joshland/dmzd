// SPDX-License-Identifier: GPL-2.0-only

package haadd

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ashbyte.com/Firewallers/dmzd/internal/cli"
)

// R-HA-53: ha add seals this node, the primary by its configured role, once the pair is confirmed and the second box released; the log has the line.
func TestSeal_RHA53_HaAddSealsThePrimaryWhenThePairIsUp(t *testing.T) {
	fastPolls(t)
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 0 })
	x, _, out := pairEnv(t, ev, newSecond())
	root := x.c.Root()
	if rc := x.bringUp(); rc != 0 {
		t.Fatalf("rc %d\n%s", rc, out)
	}
	b, err := os.ReadFile(filepath.Join(root, "var/lib/dmz/ha/seal.json"))
	if err != nil || !strings.Contains(string(b), `"sealed":true`) || !strings.Contains(string(b), `"how":"auto"`) {
		t.Fatalf("seal file %q %v", b, err)
	}
	if lg, _ := os.ReadFile(filepath.Join(root, "var/lib/dmz/ha/pair.log")); !strings.Contains(string(lg), "seal on (auto, ha add") {
		t.Errorf("pair.log %q", lg)
	}
	if !strings.Contains(out.String(), "seal: on") {
		t.Errorf("the run does not say so:\n%s", out)
	}
}

// R-HA-53: a run that fails before the pair is complete seals nothing.
func TestSeal_RHA53_HaAddFailureSealsNothing(t *testing.T) {
	fastPolls(t)
	ev := &event{}
	fakeApply(t, ev, func(string) int { return 1 })
	x, _, _ := pairEnv(t, ev, newSecond())
	if rc := x.bringUp(); rc == 0 {
		t.Fatal("expected a failure")
	}
	if _, err := os.Stat(filepath.Join(x.c.Root(), "var/lib/dmz/ha/seal.json")); err == nil {
		t.Error("sealed although the pair never came up")
	}
}

// R-HA-53: while sealed, ha add --force refuses before it touches either box; without --force the seal does not stop it.
func TestSeal_RHA53_HaAddForceRefusedWhileSealed(t *testing.T) {
	old := isRoot
	isRoot = func() bool { return true }
	t.Cleanup(func() { isRoot = old })
	x, _, out := pairEnv(t, &event{}, newSecond())
	sealed := filepath.Join(x.c.Root(), "var/lib/dmz/ha/seal.json")
	if err := os.MkdirAll(filepath.Dir(sealed), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(sealed, []byte(`{"sealed":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	opened := false
	oldS := newSession
	newSession = func(*adder, string, string) (Remote, error) { opened = true; return nil, os.ErrInvalid }
	t.Cleanup(func() { newSession = oldS })
	spec := &cli.Spec{Name: "dmzctl", Subs: []*cli.Spec{{Name: "ha", Subs: []*cli.Spec{Spec()}}}}
	rc := cli.Execute(x.c, spec, []string{"ha", "add", "--force", "root@192.0.2.50"})
	if rc == 0 || opened || !strings.Contains(out.String(), "dmzctl ha seal off") {
		t.Fatalf("rc %d, ssh opened %v\n%s", rc, opened, out)
	}
	out.Reset()
	cli.Execute(x.c, spec, []string{"ha", "add", "root@192.0.2.50"})
	if strings.Contains(out.String(), "dmzctl ha seal off") {
		t.Errorf("without --force the seal must not refuse ha add:\n%s", out)
	}
}
