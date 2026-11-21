// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"html"
	"net"
	"net/http"
	"sync"
	"time"
)

// R-WEB-52: one driver at a time, the page or the console (Q-WEB-9). The one that does not drive shows `status` read-only, says who drives, and may take over only
// after the driver releases (a command or a button) or the session ends. After pairing, the node that does not drive accepts no input until the configuration is
// executed: that hold (peer) is derived from the pairing and the saved draft, never stored.

// Who is a driver.
type Who string

// The drivers.
const (
	DriverNone    Who = "none"
	DriverPage    Who = "page"
	DriverConsole Who = "console"
	DriverPeer    Who = "peer" // the node that paired with this one drives it
)

// pageIdleDefault: a page that sends nothing for this long has ended its session (the browser was closed), and its hold ends with it.
const pageIdleDefault = 15 * time.Minute

// Driver is the one-driver rule. The zero value is usable.
type Driver struct {
	mu       sync.Mutex
	who      Who
	since    time.Time
	pageSeen time.Time
	// PeerHolds says that the peer drives this node and the configuration was not executed yet; set by the server.
	PeerHolds func() bool
	// OnChange is called (outside the lock) with the new holder after a take or a release.
	OnChange func(Who)
	// PageIdle is how long a silent page keeps the hold (default 15 minutes).
	PageIdle time.Duration
	Now      func() time.Time
	seen     map[string]bool
}

func (d *Driver) now() time.Time {
	if d.Now != nil {
		return d.Now()
	}
	return time.Now()
}

// current expires a silent page's hold; the caller holds d.mu.
func (d *Driver) current() Who {
	if d.PeerHolds != nil && d.PeerHolds() {
		return DriverPeer
	}
	if d.who == DriverPage {
		idle := d.PageIdle
		if idle == 0 {
			idle = pageIdleDefault
		}
		if d.now().Sub(d.pageSeen) > idle {
			d.who = DriverNone
		}
	}
	if d.who == "" {
		return DriverNone
	}
	return d.who
}

// Current is who drives now.
func (d *Driver) Current() Who { d.mu.Lock(); defer d.mu.Unlock(); return d.current() }

// Since is when the current holder took the hold (zero for none or the peer).
func (d *Driver) Since() time.Time { d.mu.Lock(); defer d.mu.Unlock(); return d.since }

// TouchPage records that the page is still there.
func (d *Driver) TouchPage() { d.mu.Lock(); d.pageSeen = d.now(); d.mu.Unlock() }

// Take makes who the driver. It returns the holder and true when who now drives (it already did, or nobody did); the current holder and false when someone else
// does. The peer cannot be taken: it is derived.
func (d *Driver) Take(who Who) (Who, bool) {
	d.mu.Lock()
	cur := d.current()
	if who == DriverPeer || who == DriverNone || (cur != DriverNone && cur != who) {
		d.mu.Unlock()
		return cur, false
	}
	changed := cur != who
	d.who, d.since = who, d.now()
	if who == DriverPage {
		d.pageSeen = d.now()
	}
	cb := d.OnChange
	d.mu.Unlock()
	if changed && cb != nil {
		cb(who)
	}
	return who, true
}

// Release ends who's hold; false when who did not hold it.
func (d *Driver) Release(who Who) bool {
	d.mu.Lock()
	if d.current() != who || who == DriverPeer || who == DriverNone {
		d.mu.Unlock()
		return false
	}
	d.who = DriverNone
	cb := d.OnChange
	d.mu.Unlock()
	if cb != nil {
		cb(DriverNone)
	}
	return true
}

// DriverRefusal is what the one that is not driving is told: what is refused and the way to release.
func DriverRefusal(cur Who) (what, todo string) {
	switch cur {
	case DriverPage:
		return "The web page drives this session, so the console does not change anything now.",
			"Release the page's hold first: press Release on the page (/driver), or close the page and wait for its session to end. 'status' shows this read-only."
	case DriverConsole:
		return "The console drives this session, so this page does not change anything now.",
			"Type release on the console, then send the page again. The page stays readable meanwhile."
	case DriverPeer:
		return "The other node drives: this node accepts no input until the configuration is executed on it.",
			"Nothing to do here. Run 'dmzd-webbs status' to watch."
	}
	return "Nobody drives.", ""
}

// Driver is the server's one-driver rule, made on first use.
func (s *Server) Driver() *Driver {
	s.drvOnce.Do(func() {
		s.drv.PeerHolds = func() bool {
			if s.pair == nil || s.pair.PairedBy() == nil {
				return false
			}
			_, saved := s.DraftSaved()
			return !saved
		}
		s.drv.OnChange = func(w Who) { s.opt.Activity.Event("driver", "who", string(w)) }
	})
	return &s.drv
}

// guardCheck runs for every request of a logged-in page (R-WEB-52, R-WEB-53): it reports the first request of a browser as the console lines "login accepted" and
// "page opened", and refuses a posting that changes something while the console or the peer drives, with a page that names the driver and the way to release.
func (s *Server) guardCheck(w http.ResponseWriter, r *http.Request) bool {
	d := s.Driver()
	d.TouchPage()
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		ip = r.RemoteAddr
	}
	d.mu.Lock()
	if d.seen == nil {
		d.seen = map[string]bool{}
	}
	first := !d.seen[ip]
	d.seen[ip] = true
	d.mu.Unlock()
	if first {
		s.opt.Activity.Event("login-accepted", "from", ip)
		s.opt.Activity.Event("page-opened", "from", ip)
	}
	if r.Method != http.MethodPost || r.URL.Path == "/release" || r.URL.Path == "/pair/recheck" {
		return true
	}
	if cur, ok := d.Take(DriverPage); !ok {
		what, todo := DriverRefusal(cur)
		s.opt.Activity.Event("driver-refused", "route", r.URL.Path, "driver", string(cur))
		s.refuse(w, http.StatusConflict, what, todo, "/driver", "Who drives, and release")
		return false
	}
	return true
}

// getDriver is /driver: who drives and, when the page does, the button that releases.
func (s *Server) getDriver(w http.ResponseWriter, r *http.Request) {
	cur := s.Driver().Current()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	msg := "Nobody drives: the first thing changed on the page or typed on the console takes the hold."
	form := ""
	switch cur {
	case DriverPage:
		msg = "This page drives."
		form = `<form method="post" action="/release"><button>Release</button></form>`
	case DriverConsole:
		msg = "The console drives. Type release there to let the page change things."
	case DriverPeer:
		msg = "The other node drives; this node accepts no input until the configuration is executed on it."
	}
	_, _ = w.Write([]byte(`<!doctype html><meta charset="utf-8"><title>Who drives</title><link rel="stylesheet" href="/style.css"><main><h1>Who drives</h1><p>` +
		html.EscapeString(msg) + `</p>` + form + `<p><a href="/">Back to the start</a></p></main>`))
}

// postRelease is the Release button: it ends the page's hold (never the console's or the peer's).
func (s *Server) postRelease(w http.ResponseWriter, r *http.Request) {
	if !s.Driver().Release(DriverPage) {
		cur := s.Driver().Current()
		what, todo := DriverRefusal(cur)
		if cur == DriverNone {
			what, todo = "The page did not hold the session.", ""
		}
		s.refuse(w, http.StatusConflict, what, todo, "/driver", "Who drives")
		return
	}
	http.Redirect(w, r, "/driver", http.StatusSeeOther)
}
