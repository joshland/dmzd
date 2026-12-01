// SPDX-License-Identifier: GPL-2.0-only

package backup

import (
	"os"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/paths"
	"git.ashbyte.com/Firewallers/dmzd/internal/restorepoint"
)

// R-CLI-92: `undo list` is the restore points, newest first; `undo to POINT` goes back to that one; `undo` with nothing waiting goes back to the
// last good point (the newest confirm). Each shows the diff and asks, as `restore` does.
func TestUndo_RCLI92_ListToAndLastGood(t *testing.T) {
	root := t.TempDir()
	writeAt(t, root, paths.Config, example(t)+"\n# marker-in-the-point\n")
	p, err := restorepoint.Take(root, "confirm", now.Add(-time.Hour), restorepoint.Options{})
	if err != nil {
		t.Fatal(err)
	}
	writeAt(t, root, paths.Config, example(t))

	if rc, out, _, _ := runIt(t, root, "", "undo", "list"); rc != 0 || !strings.Contains(out, p.Name) {
		t.Errorf("list: %d\n%s", rc, out)
	}
	rc, out, _, _ := runIt(t, root, "n\n", "undo")
	if rc != 1 || !strings.Contains(out, "+# marker-in-the-point") || !strings.Contains(out, "not restored") {
		t.Fatalf("undo, answer no: %d\n%s", rc, out)
	}
	if b, _ := os.ReadFile(paths.RP(root, paths.Config)); strings.Contains(string(b), "marker-in-the-point") {
		t.Fatal("undone although the answer was no")
	}
	if rc, _, e, _ := runIt(t, root, "", "undo", "--yes"); rc != 0 {
		t.Fatalf("undo --yes: %d %s", rc, e)
	}
	if b, _ := os.ReadFile(paths.RP(root, paths.Config)); !strings.Contains(string(b), "marker-in-the-point") {
		t.Error("undo did not go back to the last good point")
	}
	writeAt(t, root, paths.Config, example(t))
	if rc, _, e, _ := runIt(t, root, "", "undo", "to", p.Name, "--yes"); rc != 0 {
		t.Fatalf("undo to: %d %s", rc, e)
	}
	if b, _ := os.ReadFile(paths.RP(root, paths.Config)); !strings.Contains(string(b), "marker-in-the-point") {
		t.Error("undo to did not restore the named point")
	}
	if rc, _, e, _ := runIt(t, root, "", "undo", "to", "nope", "--yes"); rc == 0 || e == "" {
		t.Errorf("an unknown point: %d %s", rc, e)
	}
	if rc, _, e, _ := runIt(t, t.TempDir(), "", "undo", "--yes"); rc == 0 || !strings.Contains(e, "no last good") {
		t.Errorf("nothing to go back to: %d %s", rc, e)
	}
}
