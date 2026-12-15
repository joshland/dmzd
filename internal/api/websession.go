// SPDX-License-Identifier: GPL-2.0-only

package api

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/webauth"
)

// SessionPath is the web login (R-SEC-51): POST logs in, GET says who, DELETE logs out.
const SessionPath = "/v1/session"

// RequireAuth is RequireToken that also takes a web session (R-API-25, R-SEC-51): a request with a bearer token is checked as before; one with the
// session cookie gets its user's role as its scope and, unless it only reads, must carry the session's CSRF token. web nil: tokens only.
func RequireAuth(tokens *Tokens, web *webauth.Auth, next http.Handler) http.Handler {
	byToken := RequireToken(tokens, next)
	if web == nil {
		return byToken
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == SessionPath {
			serveSession(web, w, r)
			return
		}
		c, err := r.Cookie(webauth.CookieName)
		if err != nil || strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") || r.URL.Path == "/" || strings.HasPrefix(r.URL.Path, "/ui/") {
			byToken.ServeHTTP(w, r) // no session: the token path, which also serves the page and answers 401
			return
		}
		s, ok := web.Lookup(c.Value)
		if !ok {
			setActor(r, "expired session")
			jsonError(w, http.StatusUnauthorized, "the session has ended: log in again")
			return
		}
		setActor(r, "web:"+s.User)
		if r.Method != "GET" && r.Method != "HEAD" && r.Header.Get(webauth.CSRFHeader) != s.CSRF {
			jsonError(w, http.StatusForbidden, "the request lacks the session's "+webauth.CSRFHeader+" header")
			return
		}
		need := needScope(r.Method, r.URL.Path)
		if r.Method == "PUT" && strings.HasPrefix(r.URL.Path, "/v1/secrets/") {
			need = secretWriteScope(r.Context())
		}
		if !allows(s.Role, need) {
			jsonError(w, http.StatusForbidden, "web user "+s.User+" (role "+s.Role+") may not make this request")
			return
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), scopeKey{}, s.Role)))
	})
}

func jsonError(w http.ResponseWriter, code int, msg string) {
	b, _ := json.Marshal(map[string]string{"error": msg})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(append(b, '\n'))
}

type sessionView struct {
	User    string    `json:"user"`
	Role    string    `json:"role"`
	Expires time.Time `json:"expires"`
	CSRF    string    `json:"csrf"`
}

func view(s *webauth.Session) sessionView {
	return sessionView{User: s.User, Role: s.Role, Expires: s.Expires().UTC(), CSRF: s.CSRF}
}

// serveSession is the login, the who-am-I and the logout of R-SEC-51 and R-SEC-52.
func serveSession(web *webauth.Auth, w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "POST":
		var in struct{ User, Password string }
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4096))
		if json.Unmarshal(b, &in) != nil || in.User == "" {
			jsonError(w, http.StatusBadRequest, `send {"user": ..., "password": ...}`)
			return
		}
		setActor(r, "web:"+in.User)
		res, id, s, wait := web.Login(in.User, in.Password, sourceAddr(r))
		switch res {
		case webauth.LoginLocked:
			w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
			jsonError(w, http.StatusTooManyRequests, "too many failed logins: try again later")
		case webauth.LoginRefused:
			jsonError(w, http.StatusUnauthorized, "wrong user name or password")
		default:
			http.SetCookie(w, &http.Cookie{Name: webauth.CookieName, Value: id, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
			sessionReply(w, view(s))
		}
	case "GET":
		c, err := r.Cookie(webauth.CookieName)
		if err != nil {
			jsonError(w, http.StatusUnauthorized, "not logged in")
			return
		}
		s, ok := web.Lookup(c.Value)
		if !ok {
			jsonError(w, http.StatusUnauthorized, "the session has ended: log in again")
			return
		}
		setActor(r, "web:"+s.User)
		sessionReply(w, view(s))
	case "DELETE":
		if c, err := r.Cookie(webauth.CookieName); err == nil {
			if s, ok := web.Lookup(c.Value); ok {
				setActor(r, "web:"+s.User)
				if r.Header.Get(webauth.CSRFHeader) != s.CSRF {
					jsonError(w, http.StatusForbidden, "the request lacks the session's "+webauth.CSRFHeader+" header")
					return
				}
			}
			web.Logout(c.Value)
		}
		http.SetCookie(w, &http.Cookie{Name: webauth.CookieName, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil})
		sessionReply(w, map[string]bool{"logged_out": true})
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		jsonError(w, http.StatusMethodNotAllowed, "GET, POST or DELETE")
	}
}

func sourceAddr(r *http.Request) string {
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		return h
	}
	return r.RemoteAddr
}

func sessionReply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(v)
}
