// SPDX-License-Identifier: GPL-2.0-only

// Package webauth holds the web interface's own users, their sessions and the limits on failed logins (Q-WEB-14; R-SEC-52 to R-SEC-54). A web user
// is not a Linux account and not an API token: it exists only in UsersPath and opens only the web interface.
package webauth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// UsersPath is the web users file (R-SEC-52): root, mode 0600.
const UsersPath = "/etc/dmz/web-users.json"

// Iterations is the PBKDF2-HMAC-SHA256 work factor of a stored password (R-SEC-52).
const Iterations = 600000

// workFactor is what HashPassword uses: Iterations, lowered only by tests (each hash at 600000 is slow under -race).
var workFactor = Iterations

// MinPassword is the shortest password accepted (R-SEC-52).
const MinPassword = 10

// Roles are the scopes a web user may have (R-SEC-52): read, apply, or admin (Q-WEB-16: secrets and the node's own keys from the page).
var Roles = []string{"read", "apply", "admin"}

var nameRE = regexp.MustCompile(`^[a-z][a-z0-9._-]{0,31}$`)

// User is one web user as stored: the hash, never the password.
type User struct {
	Name    string    `json:"name"`
	Role    string    `json:"role"`
	Hash    string    `json:"hash,omitempty"`
	Created time.Time `json:"created"`
	// Changed is when the password was last set; a session older than it has ended (R-SEC-53).
	Changed time.Time `json:"changed"`
}

// Store is the users file. Every call reads the file, so `dmzctl web user` changes are seen by the daemon at once.
type Store struct {
	Path string
	mu   sync.Mutex
}

// HashPassword returns the stored form of a password (R-SEC-52): pbkdf2-sha256$<iterations>$<salt>$<hash>, base64 without padding.
func HashPassword(pw string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	return hashWith(pw, salt, workFactor)
}

func hashWith(pw string, salt []byte, iter int) (string, error) {
	k, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	if err != nil {
		return "", err
	}
	enc := base64.RawStdEncoding
	return fmt.Sprintf("pbkdf2-sha256$%d$%s$%s", iter, enc.EncodeToString(salt), enc.EncodeToString(k)), nil
}

// CheckPassword reports whether pw matches a stored hash, in constant time over the derived key.
func CheckPassword(stored, pw string) bool {
	f := strings.Split(stored, "$")
	if len(f) != 4 || f[0] != "pbkdf2-sha256" {
		return false
	}
	iter, err := strconv.Atoi(f[1])
	if err != nil || iter < 1 || iter > 10*Iterations {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(f[2])
	want, err2 := base64.RawStdEncoding.DecodeString(f[3])
	if err1 != nil || err2 != nil || len(want) != 32 {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, pw, salt, iter, 32)
	return err == nil && subtle.ConstantTimeCompare(got, want) == 1
}

// dummyHash is checked for an unknown user, so that it costs what a wrong password costs (R-SEC-54); made at its first use, at the work factor then.
func dummyHash() string {
	dummyOnce.Do(func() { dummy, _ = hashWith("not a password", make([]byte, 16), workFactor) })
	return dummy
}

var (
	dummyOnce sync.Once
	dummy     string
)

func (s *Store) load() ([]User, error) {
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var l []User
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("%s: %w", s.Path, err)
	}
	return l, nil
}

func (s *Store) save(l []User) error {
	sort.Slice(l, func(i, j int) bool { return l[i].Name < l[j].Name })
	b, err := json.MarshalIndent(l, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o755); err != nil {
		return err
	}
	tmp := s.Path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.Path)
}

// CheckRole refuses a role that is not a web role (R-SEC-52).
func CheckRole(role string) error {
	for _, r := range Roles {
		if r == role {
			return nil
		}
	}
	return fmt.Errorf("role %q: a web user is %s", role, strings.Join(Roles, " or "))
}

// CheckPasswordRule refuses a password that is too short (R-SEC-52).
func CheckPasswordRule(pw string) error {
	if len([]rune(pw)) < MinPassword {
		return fmt.Errorf("the password needs at least %d characters", MinPassword)
	}
	return nil
}

// Add makes a user. A name that exists is refused.
func (s *Store) Add(name, role, pw string, now time.Time) error {
	if !nameRE.MatchString(name) {
		return fmt.Errorf("user name %q: lowercase letters, digits, '.', '_' and '-', starting with a letter, at most 32", name)
	}
	if err := CheckRole(role); err != nil {
		return err
	}
	if err := CheckPasswordRule(pw); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.load()
	if err != nil {
		return err
	}
	for _, u := range l {
		if u.Name == name {
			return fmt.Errorf("user %s exists (dmzctl web user passwd %s changes the password)", name, name)
		}
	}
	return s.save(append(l, User{Name: name, Role: role, Hash: h, Created: now.UTC(), Changed: now.UTC()}))
}

// SetPassword changes a user's password; the user's sessions end (R-SEC-53).
func (s *Store) SetPassword(name, pw string, now time.Time) error {
	if err := CheckPasswordRule(pw); err != nil {
		return err
	}
	h, err := HashPassword(pw)
	if err != nil {
		return err
	}
	return s.update(name, func(u *User) { u.Hash, u.Changed = h, now.UTC() })
}

// Remove deletes a user; the user's sessions end (R-SEC-53).
func (s *Store) Remove(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.load()
	if err != nil {
		return err
	}
	for i, u := range l {
		if u.Name == name {
			return s.save(append(l[:i], l[i+1:]...))
		}
	}
	return fmt.Errorf("no web user %s", name)
}

func (s *Store) update(name string, f func(*User)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.load()
	if err != nil {
		return err
	}
	for i := range l {
		if l[i].Name == name {
			f(&l[i])
			return s.save(l)
		}
	}
	return fmt.Errorf("no web user %s", name)
}

// List returns the users without their hashes.
func (s *Store) List() ([]User, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.load()
	for i := range l {
		l[i].Hash = ""
	}
	return l, err
}

// Get returns one user, with its hash; ok is false when there is none.
func (s *Store) Get(name string) (User, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l, err := s.load()
	if err != nil {
		return User{}, false, err
	}
	for _, u := range l {
		if u.Name == name {
			return u, true, nil
		}
	}
	return User{}, false, nil
}

// Verify checks a login. An unknown user costs one hash, as a wrong password does (R-SEC-54).
func (s *Store) Verify(name, pw string) (User, bool) {
	u, ok, err := s.Get(name)
	if err != nil || !ok {
		CheckPassword(dummyHash(), pw)
		return User{}, false
	}
	return u, CheckPassword(u.Hash, pw)
}
