// SPDX-License-Identifier: GPL-2.0-only

package witness

import (
	"errors"
	"net"
	"sync"
	"time"
)

// Reply is a verified answer to a request this client sent. TSend and TRecv are offsets on the client's own monotonic clock (time since Origin): the
// lease of a grant ends at TSend+L (R-SW-25), never at TRecv+L.
type Reply struct {
	Kind, Holder, Reason string
	Epoch                uint64
	L, Left              time.Duration
	TSend, TRecv         time.Duration
	// what the witness says about itself (contract 9.1): its mode, the cause when faulted, whether it adopted an epoch above its own, the startup time left, and its
	// session (Boot, changes at every start) and sequence, which a node keeps for CheckNotice
	Mode, Cause string
	StateLost   bool
	StartLeft   time.Duration
	Boot, Seq   uint64
}

// Client is a node's side of the witness protocol. It is safe for one request at a time per call; Boot and the sequence number make every request unique.
type Client struct {
	Addr    string // host:port of the witness
	Key     []byte
	Node    string
	Pair    string
	Timeout time.Duration // how long Request waits for an answer (default R, 200 ms)

	// Origin is the instant TSend and TRecv are measured from; Now is the wall clock for the frame timestamp. Both default to the process start and time.Now.
	Origin time.Time
	Now    func() time.Time

	mu   sync.Mutex
	boot uint64
	seq  uint64
}

// NewClient fills the defaults.
func NewClient(addr string, key []byte, node, pair string) *Client {
	return &Client{Addr: addr, Key: key, Node: node, Pair: pair, Timeout: 200 * time.Millisecond, Origin: time.Now(), Now: time.Now, boot: uint64(time.Now().UnixNano())}
}

// Request sends one request and waits for its answer. An answer that does not echo this request's boot and seq, fails the MAC or names another pair or
// node is ignored (a captured answer cannot be replayed against a later request); when none valid arrives within Timeout the error is ErrNoAnswer.
func (c *Client) Request(op string, epoch uint64) (Reply, error) {
	c.mu.Lock()
	c.seq++
	seq := c.seq
	c.mu.Unlock()
	conn, err := net.Dial("udp", c.Addr)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	req := Encode(c.Key, Frame{Kind: KindReq, Op: op, Node: c.Node, Pair: c.Pair, Boot: c.boot, Seq: seq, TS: c.Now().Unix(), Epoch: epoch})
	tSend := time.Since(c.Origin) // before the write: the lease counts from the earliest instant the witness can have seen the request
	if _, err := conn.Write(req); err != nil {
		return Reply{}, err
	}
	deadline := time.Now().Add(c.Timeout)
	buf := make([]byte, MaxFrame+1)
	for {
		_ = conn.SetReadDeadline(deadline)
		n, err := conn.Read(buf)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return Reply{}, ErrNoAnswer
			}
			return Reply{}, err
		}
		f, derr := Decode(c.Key, buf[:n])
		if derr != nil || f.Kind == KindReq || f.Pair != c.Pair || f.Node != c.Node || f.RBoot != c.boot || f.RSeq != seq {
			continue
		}
		return Reply{Kind: f.Kind, Holder: f.Holder, Reason: f.Reason, Epoch: f.Epoch,
			L: time.Duration(f.LMS) * time.Millisecond, Left: time.Duration(f.LeftMS) * time.Millisecond,
			TSend: tSend, TRecv: time.Since(c.Origin), Mode: f.Mode, Cause: f.Cause, StateLost: f.Lost,
			StartLeft: time.Duration(f.Start) * time.Millisecond, Boot: f.Boot, Seq: f.Seq}, nil
	}
}

// ErrNoAnswer is returned when the witness did not answer in time (unreachable, down or the datagram was lost).
var ErrNoAnswer = errors.New("the witness did not answer")
