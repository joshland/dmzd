// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestChannel_RSW18_Vectors reproduces the worked example of 11.10.1.
func TestChannel_RSW18_Vectors(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := sha256hex(nil); got != emptyHash {
		t.Fatalf("empty hash %s", got)
	}
	if got := sha256hex([]byte("{}")); got != "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Fatalf("{} hash %s", got)
	}
	if got := SignRequest(key, "GET", "/state", nil, 1761400000); got != "3525fe98f119c5487566872548fe9733425fd5398b5b39d1d47a7c242499fa2c" {
		t.Errorf("GET /state: %s", got)
	}
	reqSig := SignRequest(key, "POST", "/release", []byte("{}"), 1761400001)
	if reqSig != "9597eb2e52e9a7a17b3f1f8a7ae65e4c4ca92219116ff7dc7c139dd39d75f9b2" {
		t.Errorf("POST /release: %s", reqSig)
	}
	body := []byte(`{"ok": true, "why": "released"}`)
	if got := SignResponse(key, 200, body, 1761400001, reqSig); got != "45822ee8ba4b6703e1d73f989e1c30aaf7bc807987bd20346ffba5bfd90cb4db" {
		t.Errorf("answer: %s", got)
	}
	// the answer body the guard writes is exactly those bytes
	g := newTestGuard(t, "primary")
	g.sys.setFile("/run/dmz/ha.state", "MASTER\n")
	_, b, _ := g.guard.releaseDoc(nil)
	if string(b) != `{"ok": false, "why": "not active"}` {
		t.Errorf("release body %s", b)
	}
	if string(pyEncode(obj{{"ok", true}, {"why", "released"}})) != string(body) {
		t.Error("answer body encoding")
	}
}

type chanFixture struct {
	now     float64
	replay  *Replay
	calls   [][]byte
	secret  []byte
	handler map[[2]string]Handler
}

func newChan() *chanFixture {
	f := &chanFixture{now: 1_000_000, secret: []byte("s3cret")}
	f.replay = NewReplay(func() float64 { return f.now })
	f.handler = map[[2]string]Handler{
		{"GET", "/state"}: func([]byte) (int, []byte, error) { return 200, []byte(`{"vrrp": "MASTER"}`), nil },
		{"POST", "/release"}: func(b []byte) (int, []byte, error) {
			f.calls = append(f.calls, b)
			return 200, []byte(`{"ok": true}`), nil
		},
		{"GET", "/lease"}: func([]byte) (int, []byte, error) { return 404, []byte(`{"error": "no lease"}`), nil },
		{"GET", "/boom"}:  func([]byte) (int, []byte, error) { return 0, nil, errors.New("bug") },
	}
	return f
}

func (f *chanFixture) RoundTrip(req Request, _ time.Duration) (Reply, error) {
	return Serve(f.secret, f.handler, f.replay, req), nil
}

func (f *chanFixture) clock() float64 { return f.now }

func (f *chanFixture) raw(method, p string, body []byte, ts int64, sig string) Reply {
	return Serve(f.secret, f.handler, f.replay, Request{Method: method, Path: p, ContentLength: len(body), Body: body, Time: strconv.FormatInt(ts, 10), Sig: sig})
}

func TestChannel_RSW18_GoodAndSignedErrors(t *testing.T) {
	f := newChan()
	for _, c := range []struct {
		method, path, body string
		status             int
		answer             string
	}{
		{"GET", "/state", "", 200, `{"vrrp": "MASTER"}`},
		{"POST", "/release", "{}", 200, `{"ok": true}`},
		{"GET", "/lease", "", 404, `{"error": "no lease"}`},
		{"GET", "/nothing", "", 404, `{"error": "unknown call"}`},
		{"GET", "/boom", "", 500, `{"error": "bug"}`},
	} {
		f.now++ // identical requests in one second collide on the replay cache
		st, body, err := PeerCall(f.secret, f, c.method, c.path, []byte(c.body), time.Second, f.clock)
		if err != nil || st != c.status || string(body) != c.answer {
			t.Errorf("%s %s: %d %s %v", c.method, c.path, st, body, err)
		}
	}
	if len(f.calls) != 1 || string(f.calls[0]) != "{}" {
		t.Fatal(f.calls)
	}
}

func TestChannel_RSW18_Refusals(t *testing.T) {
	f := newChan()
	ts := int64(f.now)
	sign := func(key []byte, m, p string, b string, ts int64) string { return SignRequest(key, m, p, []byte(b), ts) }
	for _, c := range []struct {
		name   string
		method string
		path   string
		body   string
		ts     int64
		sig    string
		want   int
		err    string
	}{
		{"wrong secret", "GET", "/state", "", ts, sign([]byte("other"), "GET", "/state", "", ts), 403, "bad signature"},
		{"modified body", "POST", "/release", `{"x":1}`, ts, sign(f.secret, "POST", "/release", "{}", ts), 403, "bad signature"},
		{"modified path", "GET", "/lease", "", ts, sign(f.secret, "GET", "/state", "", ts), 403, "bad signature"},
		{"too old", "POST", "/release", "{}", ts - ReplayWindow - 1, sign(f.secret, "POST", "/release", "{}", ts-ReplayWindow-1), 403, "stale or replayed"},
		{"too new", "POST", "/release", "{}", ts + ReplayWindow + 1, sign(f.secret, "POST", "/release", "{}", ts+ReplayWindow+1), 403, "stale or replayed"},
		{"the window edge", "GET", "/state", "", ts - ReplayWindow, sign(f.secret, "GET", "/state", "", ts-ReplayWindow), 200, ""},
	} {
		r := f.raw(c.method, c.path, []byte(c.body), c.ts, c.sig)
		if r.Status != c.want || (c.err != "" && !strings.Contains(string(r.Body), c.err)) {
			t.Errorf("%s: %d %s", c.name, r.Status, r.Body)
		}
		if c.want == 403 && r.Sig != "" {
			t.Errorf("%s: a refusal must be unsigned", c.name)
		}
	}
	if len(f.calls) != 0 {
		t.Fatal("a refused request ran its handler")
	}
	// no signature, no timestamp, too large: all unsigned
	if r := f.raw("GET", "/state", nil, 0, ""); r.Status != 403 {
		t.Error(r.Status)
	}
	r := Serve(f.secret, f.handler, f.replay, Request{Method: "GET", Path: "/state"})
	if r.Status != 403 || !strings.Contains(string(r.Body), "no timestamp") || r.Sig != "" || r.Time == "" {
		t.Errorf("%d %s %q", r.Status, r.Body, r.Sig)
	}
	r = Serve(f.secret, f.handler, f.replay, Request{Method: "POST", Path: "/release", ContentLength: MaxBody + 1})
	if r.Status != 413 || r.Sig != "" {
		t.Errorf("%d", r.Status)
	}
}

func TestChannel_RSW18_ReplayIsRefused(t *testing.T) {
	f := newChan()
	ts := int64(f.now)
	sig := SignRequest(f.secret, "POST", "/release", []byte("{}"), ts)
	if r := f.raw("POST", "/release", []byte("{}"), ts, sig); r.Status != 200 {
		t.Fatal(r.Status)
	}
	if r := f.raw("POST", "/release", []byte("{}"), ts, sig); r.Status != 403 {
		t.Fatal("replayed request accepted")
	}
	f.now += 21 // the memory is 2 x the window, but the time check refuses it first
	if r := f.raw("POST", "/release", []byte("{}"), ts, sig); r.Status != 403 {
		t.Fatal("old request accepted")
	}
	if len(f.calls) != 1 {
		t.Fatal(len(f.calls))
	}
}

type fakeTransport func(Request) (Reply, error)

func (f fakeTransport) RoundTrip(r Request, _ time.Duration) (Reply, error) { return f(r) }

func TestChannel_RSW18_ForgedOrBrokenAnswersAreNotBelieved(t *testing.T) {
	f := newChan()
	body := []byte(`{"vrrp": "BACKUP"}`)
	ts := strconv.Itoa(int(f.now))
	for _, c := range []struct {
		name string
		rep  Reply
		err  error
		want string
	}{
		{"forged signature", Reply{200, ts, strings.Repeat("00", 32), body}, nil, "bad signature"},
		{"unsigned", Reply{200, ts, "", body}, nil, "bad signature"},
		{"no timestamp", Reply{200, "", "", body}, nil, "without a timestamp"},
		{"dead peer", Reply{}, errors.New("connection refused"), "connection refused"},
	} {
		tr := fakeTransport(func(Request) (Reply, error) { return c.rep, c.err })
		if _, _, err := PeerCall(f.secret, tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// a correctly signed answer that is too old
	tr := fakeTransport(func(r Request) (Reply, error) {
		old := int64(f.now) - ReplayWindow - 1
		return Reply{200, strconv.FormatInt(old, 10), SignResponse(f.secret, 200, body, old, r.Sig), body}, nil
	})
	if _, _, err := PeerCall(f.secret, tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("old answer: %v", err)
	}
}
