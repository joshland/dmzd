// SPDX-License-Identifier: GPL-2.0-only

package webauth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var t0 = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

// TestMain lowers the work factor: a hash at 600000 iterations takes seconds under -race. TestStore_RSEC50_HashNotPassword checks the real one.
func TestMain(m *testing.M) {
	workFactor = 1000
	os.Exit(m.Run())
}

func newAuth(t *testing.T) (*Auth, *time.Time) {
	t.Helper()
	now := t0
	a := New(filepath.Join(t.TempDir(), "web-users.json"))
	a.Now = func() time.Time { return now }
	if err := a.Users.Add("alex", "apply", "correct horse battery", t0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	return a, &now
}

// R-SEC-50: the stored form is PBKDF2-SHA256 with 600000 iterations and a salt; the file never holds the password and is mode 0600.
func TestStore_RSEC50_HashNotPassword(t *testing.T) {
	workFactor = Iterations
	defer func() { workFactor = 1000 }()
	a, _ := newAuth(t)
	b, err := os.ReadFile(a.Users.Path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "correct horse") || !strings.Contains(string(b), `"pbkdf2-sha256$600000$`) {
		t.Errorf("file:\n%s", b)
	}
	if fi, _ := os.Stat(a.Users.Path); fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	u, _, _ := a.Users.Get("alex")
	if !CheckPassword(u.Hash, "correct horse battery") || CheckPassword(u.Hash, "correct horse batterY") {
		t.Error("the hash does not check")
	}
	h1, _ := HashPassword("same password")
	h2, _ := HashPassword("same password")
	if h1 == h2 {
		t.Error("no salt: two hashes of one password are equal")
	}
	l, _ := a.Users.List()
	if len(l) != 1 || l[0].Hash != "" {
		t.Errorf("List shows a hash: %+v", l)
	}
}

// R-SEC-50: a web user's role is read, apply or admin (Q-WEB-16), never another scope; a short password and a bad name are refused; a name is added once.
func TestStore_RSEC50_Rules(t *testing.T) {
	a, _ := newAuth(t)
	for _, c := range []struct{ name, role, pw, want string }{
		{"sam", "capture", "long enough pw", "role"},
		{"sam", "peer", "long enough pw", "role"},
		{"sam", "read", "short", "at least 10"},
		{"Sam", "read", "long enough pw", "user name"},
		{"alex", "read", "long enough pw", "exists"},
	} {
		if err := a.Users.Add(c.name, c.role, c.pw, t0); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("Add(%s, %s): %v, want %q", c.name, c.role, err, c.want)
		}
	}
	if err := a.Users.Add("sam", "read", "long enough pw", t0); err != nil {
		t.Error(err)
	}
	if err := a.Users.Add("kim", "admin", "long enough pw", t0); err != nil { // Q-WEB-16
		t.Error(err)
	}
}

// R-SEC-51: a session ends after 30 idle minutes or 12 hours, at logout, and when its user is removed or its password changed.
func TestSession_RSEC51_Ends(t *testing.T) {
	a, now := newAuth(t)
	login := func() string {
		res, id, s, _ := a.Login("alex", "correct horse battery", "192.0.2.1")
		if res != LoginOK || id == "" || s.CSRF == "" || s.Role != "apply" {
			t.Fatalf("login: %v %q %+v", res, id, s)
		}
		return id
	}
	id := login()
	*now = now.Add(29 * time.Minute)
	if _, ok := a.Lookup(id); !ok {
		t.Fatal("ended before 30 idle minutes")
	}
	*now = now.Add(31 * time.Minute)
	if _, ok := a.Lookup(id); ok {
		t.Error("alive after 31 idle minutes")
	}
	id = login()
	for i := 0; i < 25; i++ { // active every 29 minutes: still ends at 12 h
		*now = now.Add(29 * time.Minute)
		if _, ok := a.Lookup(id); !ok {
			if i < 24 {
				t.Fatalf("ended after %d minutes", (i+1)*29)
			}
		}
	}
	if _, ok := a.Lookup(id); ok {
		t.Error("alive after 12 hours")
	}
	id = login()
	a.Logout(id)
	if _, ok := a.Lookup(id); ok {
		t.Error("alive after logout")
	}
	id = login()
	*now = now.Add(time.Minute)
	if err := a.Users.SetPassword("alex", "another long password", *now); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Lookup(id); ok {
		t.Error("alive after the password changed")
	}
	res, id, _, _ := a.Login("alex", "another long password", "192.0.2.1")
	if res != LoginOK {
		t.Fatal("the new password does not log in")
	}
	if err := a.Users.Remove("alex"); err != nil {
		t.Fatal(err)
	}
	if _, ok := a.Lookup(id); ok {
		t.Error("alive after the user was removed")
	}
}

// R-SEC-52: five failures lock the user name for 15 minutes, twenty lock the source address; a locked login is refused even with the right password.
func TestLogin_RSEC52_Locks(t *testing.T) {
	a, now := newAuth(t)
	for i := 0; i < 5; i++ {
		if res, _, _, _ := a.Login("alex", "wrong password", "192.0.2.1"); res != LoginRefused {
			t.Fatalf("failure %d: %v", i+1, res)
		}
	}
	if res, _, _, wait := a.Login("alex", "correct horse battery", "192.0.2.9"); res != LoginLocked || wait <= 0 || wait > LockFor {
		t.Fatalf("after 5 failures: %v %v", res, wait)
	}
	*now = now.Add(LockFor)
	if res, _, _, _ := a.Login("alex", "correct horse battery", "192.0.2.9"); res != LoginOK {
		t.Fatalf("after the lock: %v", res)
	}
	// one address trying many names
	for i := 0; i < 20; i++ {
		a.Login("user"+string(rune('a'+i)), "wrong password", "198.51.100.7")
	}
	if res, _, _, _ := a.Login("alex", "correct horse battery", "198.51.100.7"); res != LoginLocked {
		t.Errorf("after 20 failures from one address: %v", res)
	}
	if res, _, _, _ := a.Login("alex", "correct horse battery", "198.51.100.8"); res != LoginOK {
		t.Errorf("another address is locked too: %v", res)
	}
	// failures older than the window do not count
	b, now2 := newAuth(t)
	for i := 0; i < 4; i++ {
		b.Login("alex", "wrong password", "192.0.2.1")
	}
	*now2 = now2.Add(FailWindow)
	b.Login("alex", "wrong password", "192.0.2.1")
	if res, _, _, _ := b.Login("alex", "correct horse battery", "192.0.2.1"); res != LoginOK {
		t.Errorf("old failures counted: %v", res)
	}
}
