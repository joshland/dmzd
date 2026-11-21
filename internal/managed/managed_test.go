// SPDX-License-Identifier: GPL-2.0-only

package managed

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestMarker_RCLI57_RoundTrip(t *testing.T) {
	root := t.TempDir()
	if m, err := Read(root); err != nil || m != nil {
		t.Fatalf("no marker yet: %v %v", m, err)
	}
	since := time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC)
	if err := Write(root, since); err != nil {
		t.Fatal(err)
	}
	m, err := Read(root)
	if err != nil || m == nil || m.By != "terraform" || !m.Since.Equal(since) {
		t.Fatalf("read back: %+v %v", m, err)
	}
	st, _ := os.Stat(root + "/var/lib/dmz/managed")
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", st.Mode())
	}
	// an existing marker is left alone
	if err := Write(root, since.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if m, _ := Read(root); !m.Since.Equal(since) {
		t.Errorf("rewritten: %v", m.Since)
	}
	if err := Remove(root); err != nil {
		t.Fatal(err)
	}
	if m, _ := Read(root); m != nil {
		t.Error("still there")
	}
	if err := Remove(root); err != nil {
		t.Errorf("removing nothing: %v", err)
	}
}

func TestRefuse_RCLI57_NamesTheMarkerAndTheWayOut(t *testing.T) {
	root := t.TempDir()
	if err := Refuse(root, "apply"); err != nil {
		t.Fatalf("not managed: %v", err)
	}
	_ = Write(root, time.Date(2026, 11, 21, 10, 0, 0, 0, time.UTC))
	err := Refuse(root, "apply")
	if err == nil {
		t.Fatal("no refusal")
	}
	for _, w := range []string{"Terraform-managed", "2026-11-21", "change it with Terraform", "dmzctl unmanage", "apply"} {
		if !strings.Contains(err.Error(), w) {
			t.Errorf("%q missing from %q", w, err)
		}
	}
}

func TestRelease_RCLI57_RecordsAndAReadoptClears(t *testing.T) {
	root := t.TempDir()
	_ = Write(root, time.Now())
	at := time.Date(2026, 11, 22, 8, 0, 0, 0, time.UTC)
	if err := Release(root, at); err != nil {
		t.Fatal(err)
	}
	if m, _ := Read(root); m != nil {
		t.Error("marker left")
	}
	r, err := Released(root)
	if err != nil || r == nil || !r.At.Equal(at) {
		t.Fatalf("released: %+v %v", r, err)
	}
	_ = Write(root, at)
	if r, _ := Released(root); r != nil {
		t.Error("a new adoption leaves the release record")
	}
}
