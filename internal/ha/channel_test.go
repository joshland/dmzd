// SPDX-License-Identifier: GPL-2.0-only

package ha

import (
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	nonceA = "00112233445566778899aabbccddeeff"
	nonceB = "ffeeddccbbaa99887766554433221100"
)

// TestChannel_RSW42_Vectors reproduces the worked example of contract ha-guard 3.1 (the vectors were cross-checked with an independent HMAC in Python).
func TestChannel_RSW42_Vectors(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	const emptyHash = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	if got := sha256hex(nil); got != emptyHash {
		t.Fatalf("empty hash %s", got)
	}
	if got := sha256hex([]byte("{}")); got != "44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a" {
		t.Fatalf("{} hash %s", got)
	}
	if got := SignRequest(key, "GET", "/state", nil, 1761400000, nonceA, "primary", "secondary"); got != "ba11c02913378bb02c1bfca0713d9803c134dfbebed6063751dd62f6eea3c126" {
		t.Errorf("GET /state: %s", got)
	}
	reqSig := SignRequest(key, "POST", "/release", []byte("{}"), 1761400001, nonceB, "secondary", "primary")
	if reqSig != "e5014b3228217ad2a4232e8aed7fb6dc5897a8ae1df2ceb087acc8ed80b89fb1" {
		t.Errorf("POST /release: %s", reqSig)
	}
	body := []byte(`{"ok": true, "why": "released"}`)
	if got := SignResponse(key, 200, body, 1761400001, reqSig, nonceB, "primary"); got != "980a334a01b578ef6f0f8ffdb25f887b934b30a8bf453f02b1d8e42ae4752062" {
		t.Errorf("answer: %s", got)
	}
	// each part is covered: changing the sender, the receiver or the nonce changes the signature
	base := SignRequest(key, "GET", "/state", nil, 1, nonceA, "primary", "secondary")
	for name, other := range map[string]string{
		"sender":   SignRequest(key, "GET", "/state", nil, 1, nonceA, "secondary", "secondary"),
		"receiver": SignRequest(key, "GET", "/state", nil, 1, nonceA, "primary", "primary"),
		"nonce":    SignRequest(key, "GET", "/state", nil, 1, nonceB, "primary", "secondary"),
	} {
		if other == base {
			t.Errorf("the %s is not in the signature", name)
		}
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

// chanFixture is the server side of a pair: the node "secondary", called by "primary".
type chanFixture struct {
	now     float64
	replay  *Replay
	calls   [][]byte
	secret  []byte
	handler map[[2]string]Handler
}

const fixtureSelf = "secondary"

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
	return Serve(f.secret, fixtureSelf, f.handler, f.replay, req), nil
}

func (f *chanFixture) clock() float64 { return f.now }

// call is PeerCall as the node "primary".
func (f *chanFixture) call(method, path, body string) (int, []byte, error) {
	return PeerCall(f.secret, "primary", f, method, path, []byte(body), time.Second, f.clock)
}

// signed builds a request the way the primary does, with the given identity parts, for the refusal tests.
func (f *chanFixture) signed(key []byte, method, p, body string, ts int64, nonce, from, to string) Request {
	return Request{Method: method, Path: p, ContentLength: len(body), Body: []byte(body), Time: strconv.FormatInt(ts, 10), Nonce: nonce, From: from, To: to,
		Version: SyncVersion, Sig: SignRequest(key, method, p, []byte(body), ts, nonce, from, to)}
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
		st, body, err := f.call(c.method, c.path, c.body)
		if err != nil || st != c.status || string(body) != c.answer {
			t.Errorf("%s %s: %d %s %v", c.method, c.path, st, body, err)
		}
	}
	if len(f.calls) != 1 || string(f.calls[0]) != "{}" {
		t.Fatal(f.calls)
	}
}

// TestChannel_RSW42_TwoIdenticalCallsInOneSecond: the nonce makes them two requests (before R-SW-42 the second was refused as a replay).
func TestChannel_RSW42_TwoIdenticalCallsInOneSecond(t *testing.T) {
	f := newChan()
	for i := 0; i < 3; i++ {
		if st, _, err := f.call("GET", "/state", ""); err != nil || st != 200 {
			t.Fatalf("call %d: %d %v", i, st, err)
		}
	}
}

func TestChannel_RSW18_Refusals(t *testing.T) {
	f := newChan()
	ts := int64(f.now)
	other := []byte("other")
	for _, c := range []struct {
		name string
		req  Request
		want int
		err  string
	}{
		{"wrong secret", f.signed(other, "GET", "/state", "", ts, nonceA, "primary", "secondary"), 403, "bad signature"},
		{"modified body", func() Request {
			r := f.signed(f.secret, "POST", "/release", "{}", ts, nonceA, "primary", "secondary")
			r.Body = []byte(`{"x":1}`)
			return r
		}(), 403, "bad signature"},
		{"modified path", func() Request {
			r := f.signed(f.secret, "GET", "/state", "", ts, nonceA, "primary", "secondary")
			r.Path = "/lease"
			return r
		}(), 403, "bad signature"},
		{"modified nonce", func() Request {
			r := f.signed(f.secret, "GET", "/state", "", ts, nonceA, "primary", "secondary")
			r.Nonce = nonceB
			return r
		}(), 403, "bad signature"},
		{"short nonce", f.signed(f.secret, "GET", "/state", "", ts, "abcd", "primary", "secondary"), 403, "bad signature"},
		{"too old", f.signed(f.secret, "POST", "/release", "{}", ts-ReplayWindow-1, nonceA, "primary", "secondary"), 403, "stale or replayed"},
		{"too new", f.signed(f.secret, "POST", "/release", "{}", ts+ReplayWindow+1, nonceB, "primary", "secondary"), 403, "stale or replayed"},
		{"version 1", func() Request {
			r := f.signed(f.secret, "GET", "/state", "", ts, nonceA, "primary", "secondary")
			r.Version = ""
			return r
		}(), 403, "unsupported sync version"},
		{"the window edge", f.signed(f.secret, "GET", "/state", "", ts-ReplayWindow, "11112222333344445555666677778888", "primary", "secondary"), 200, ""},
	} {
		r := Serve(f.secret, fixtureSelf, f.handler, f.replay, c.req)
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
	r := Serve(f.secret, fixtureSelf, f.handler, f.replay, Request{Method: "GET", Path: "/state", Version: SyncVersion})
	if r.Status != 403 || !strings.Contains(string(r.Body), "no timestamp") || r.Sig != "" || r.Time == "" {
		t.Errorf("%d %s %q", r.Status, r.Body, r.Sig)
	}
	r = Serve(f.secret, fixtureSelf, f.handler, f.replay, Request{Method: "POST", Path: "/release", ContentLength: MaxBody + 1})
	if r.Status != 413 || r.Sig != "" {
		t.Errorf("%d", r.Status)
	}
}

// TestChannel_RSW42_ReflectedAndSelfClaimedRequestsAreRefused: a request the node signed itself, bounced back to it, and a request that claims to
// come from the node itself, carry valid signatures and are still refused (S-3, report-05).
func TestChannel_RSW42_ReflectedAndSelfClaimedRequestsAreRefused(t *testing.T) {
	f := newChan()
	ts := int64(f.now)
	for _, c := range []struct {
		name         string
		from, to, id string
	}{
		{"the node's own request bounced back to it", "secondary", "primary", "00000000000000000000000000000001"},
		{"a self-claim: from itself, to itself", "secondary", "secondary", "00000000000000000000000000000002"},
		{"a request for the other node", "primary", "primary", "00000000000000000000000000000003"},
		{"an unknown sender", "witness", "secondary", "00000000000000000000000000000004"},
	} {
		r := Serve(f.secret, fixtureSelf, f.handler, f.replay, f.signed(f.secret, "GET", "/state", "", ts, c.id, c.from, c.to))
		if r.Status != 403 || !strings.Contains(string(r.Body), "wrong sender or receiver") || r.Sig != "" {
			t.Errorf("%s: %d %s", c.name, r.Status, r.Body)
		}
	}
	// and the client refuses an answer from the wrong node, or one that is a copy of its own request signed as itself
	tr := fakeTransport(func(r Request) (Reply, error) {
		body := []byte(`{"vrrp": "MASTER"}`)
		ts := int64(f.now)
		return Reply{Status: 200, Time: strconv.FormatInt(ts, 10), From: "primary", Sig: SignResponse(f.secret, 200, body, ts, r.Sig, r.Nonce, "primary"), Body: body}, nil
	})
	if _, _, err := PeerCall(f.secret, "primary", tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Errorf("an answer signed as ourselves was believed: %v", err)
	}
}

func TestChannel_RSW18_ReplayIsRefused(t *testing.T) {
	f := newChan()
	ts := int64(f.now)
	req := f.signed(f.secret, "POST", "/release", "{}", ts, nonceA, "primary", "secondary")
	if r := Serve(f.secret, fixtureSelf, f.handler, f.replay, req); r.Status != 200 {
		t.Fatal(r.Status)
	}
	if r := Serve(f.secret, fixtureSelf, f.handler, f.replay, req); r.Status != 403 {
		t.Fatal("replayed request accepted")
	}
	f.now += 21 // the memory is 2 x the window, but the time check refuses it first
	if r := Serve(f.secret, fixtureSelf, f.handler, f.replay, req); r.Status != 403 {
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
		{"forged signature", Reply{200, ts, strings.Repeat("00", 32), "secondary", body}, nil, "bad signature"},
		{"unsigned", Reply{200, ts, "", "secondary", body}, nil, "bad signature"},
		{"no timestamp", Reply{200, "", "", "secondary", body}, nil, "without a timestamp"},
		{"dead peer", Reply{}, errors.New("connection refused"), "connection refused"},
	} {
		tr := fakeTransport(func(Request) (Reply, error) { return c.rep, c.err })
		if _, _, err := PeerCall(f.secret, "primary", tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// a correctly signed answer that is too old
	tr := fakeTransport(func(r Request) (Reply, error) {
		old := int64(f.now) - ReplayWindow - 1
		return Reply{200, strconv.FormatInt(old, 10), SignResponse(f.secret, 200, body, old, r.Sig, r.Nonce, "secondary"), "secondary", body}, nil
	})
	if _, _, err := PeerCall(f.secret, "primary", tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), "too old") {
		t.Errorf("old answer: %v", err)
	}
	// an answer that was signed for another request (another nonce) is refused
	tr = fakeTransport(func(r Request) (Reply, error) {
		n := int64(f.now)
		return Reply{200, strconv.FormatInt(n, 10), SignResponse(f.secret, 200, body, n, r.Sig, nonceA, "secondary"), "secondary", body}, nil
	})
	if _, _, err := PeerCall(f.secret, "primary", tr, "GET", "/state", nil, time.Second, f.clock); err == nil || !strings.Contains(err.Error(), "bad signature") {
		t.Errorf("answer for another nonce: %v", err)
	}
}
