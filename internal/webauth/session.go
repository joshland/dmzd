// SPDX-License-Identifier: GPL-2.0-only

package webauth

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

// The session limits of R-SEC-51 and the failed-login limits of R-SEC-52.
const (
	IdleTimeout  = 30 * time.Minute
	MaxLifetime  = 12 * time.Hour
	FailWindow   = 15 * time.Minute
	LockFor      = 15 * time.Minute
	MaxUserFails = 5
	MaxAddrFails = 20
)

// CookieName is the session cookie (R-SEC-51).
const CookieName = "dmz_session"

// CSRFHeader carries the session's CSRF token on a request that changes something (R-SEC-51).
const CSRFHeader = "X-Dmz-CSRF"

// Session is a logged-in user. Only the SHA-256 of its id is kept (R-SEC-51).
type Session struct {
	User    string
	Role    string
	CSRF    string
	Started time.Time
	Seen    time.Time
}

// Expires is when the session ends if nothing more happens.
func (s Session) Expires() time.Time {
	idle, max := s.Seen.Add(IdleTimeout), s.Started.Add(MaxLifetime)
	if idle.Before(max) {
		return idle
	}
	return max
}

// Auth is the web login of one daemon: the users file, the sessions in memory, the failure counts.
type Auth struct {
	Users *Store
	Now   func() time.Time

	mu       sync.Mutex
	sessions map[[32]byte]*Session
	fails    map[string][]time.Time // "user:<name>" and "addr:<ip>"
	locked   map[string]time.Time
}

// New is an Auth over the users file at path.
func New(path string) *Auth {
	return &Auth{Users: &Store{Path: path}, Now: time.Now}
}

func (a *Auth) init() {
	if a.sessions == nil {
		a.sessions, a.fails, a.locked = map[[32]byte]*Session{}, map[string][]time.Time{}, map[string]time.Time{}
	}
}

func token() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// LoginResult is what Login decided.
type LoginResult int

const (
	LoginOK LoginResult = iota
	LoginRefused
	LoginLocked
)

// Login checks a user name and password from addr. A lock is checked first and costs no hash; a success clears the user's failures.
// It returns the session id for the cookie and the session.
func (a *Auth) Login(user, pw, addr string) (LoginResult, string, *Session, time.Duration) {
	now := a.Now()
	a.mu.Lock()
	a.init()
	for _, k := range []string{"user:" + user, "addr:" + addr} {
		if until, ok := a.locked[k]; ok && now.Before(until) {
			a.mu.Unlock()
			return LoginLocked, "", nil, until.Sub(now)
		}
	}
	a.mu.Unlock()

	u, ok := a.Users.Verify(user, pw)

	a.mu.Lock()
	defer a.mu.Unlock()
	if !ok {
		a.fail("user:"+user, MaxUserFails, now)
		a.fail("addr:"+addr, MaxAddrFails, now)
		return LoginRefused, "", nil, 0
	}
	delete(a.fails, "user:"+user)
	id := token()
	s := &Session{User: u.Name, Role: u.Role, CSRF: token(), Started: now, Seen: now}
	a.sessions[sha256.Sum256([]byte(id))] = s
	return LoginOK, id, s, 0
}

// fail counts a failure under key and locks it at max within the window (R-SEC-52).
func (a *Auth) fail(key string, max int, now time.Time) {
	var keep []time.Time
	for _, t := range a.fails[key] {
		if now.Sub(t) < FailWindow {
			keep = append(keep, t)
		}
	}
	keep = append(keep, now)
	a.fails[key] = keep
	if len(keep) >= max {
		a.locked[key] = now.Add(LockFor)
		delete(a.fails, key)
	}
}

// Lookup returns the live session of a cookie value and marks it seen. A session whose user is gone, whose role changed or whose password was set
// after its start has ended (R-SEC-51).
func (a *Auth) Lookup(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	key := sha256.Sum256([]byte(id))
	now := a.Now()
	a.mu.Lock()
	a.init()
	s, ok := a.sessions[key]
	if ok && !now.Before(s.Expires()) {
		delete(a.sessions, key)
		ok = false
	}
	a.mu.Unlock()
	if !ok {
		return nil, false
	}
	u, found, err := a.Users.Get(s.User)
	if err != nil || !found || u.Role != s.Role || u.Changed.After(s.Started) {
		a.mu.Lock()
		delete(a.sessions, key)
		a.mu.Unlock()
		return nil, false
	}
	a.mu.Lock()
	s.Seen = now
	c := *s
	a.mu.Unlock()
	return &c, true
}

// Logout ends a session.
func (a *Auth) Logout(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.init()
	delete(a.sessions, sha256.Sum256([]byte(id)))
}
