// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha"
)

// syncServer serves the sync channel (11.10.1) on one listener: HTTP/1.0, one request per connection, the checks are ha.Serve's.
type syncServer struct {
	ln   net.Listener
	g    *ha.Guard
	wg   sync.WaitGroup
	slot chan struct{} // the connection cap (R-SEC-36)
}

// MaxSyncConns is how many connections the sync channel serves at once (R-SEC-36). The peer opens one at a time, one request per connection; the cap
// keeps a flood on the HA link from costing a goroutine and a socket each. Over it, a connection is closed without being read.
var MaxSyncConns = 16

// maxSyncHeader is the most a request may spend on its request line and headers.
const maxSyncHeader = 64 << 10

func serveSync(ln net.Listener, g *ha.Guard) *syncServer {
	s := &syncServer{ln: ln, g: g, slot: make(chan struct{}, MaxSyncConns)}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			select {
			case s.slot <- struct{}{}:
			default:
				_ = c.Close() // over the cap
				continue
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); defer func() { <-s.slot }(); s.conn(c) }()
		}
	}()
	return s
}

func (s *syncServer) close() {
	s.ln.Close()
	s.wg.Wait()
}

func (s *syncServer) conn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	req, err := http.ReadRequest(bufio.NewReader(io.LimitReader(c, maxSyncHeader+ha.MaxBody)))
	if err != nil {
		return
	}
	var rep ha.Reply
	switch req.Method {
	case "GET", "POST":
		hr := ha.Request{Method: req.Method, Path: req.RequestURI, Time: req.Header.Get("X-Dmz-Time"), Sig: req.Header.Get("X-Dmz-Sig"),
			Nonce: req.Header.Get("X-Dmz-Nonce"), From: req.Header.Get("X-Dmz-From"), To: req.Header.Get("X-Dmz-To"), Version: req.Header.Get("X-Dmz-Sync")}
		n := int(max(req.ContentLength, 0))
		hr.ContentLength = n
		if n <= ha.MaxBody && n > 0 {
			hr.Body = make([]byte, n)
			if _, err := io.ReadFull(req.Body, hr.Body); err != nil {
				return
			}
		}
		rep = s.g.HandleSync(hr)
	default:
		rep = ha.Reply{Status: 501, Body: []byte(`{"error": "unsupported method"}`)}
	}
	var b bytes.Buffer
	fmt.Fprintf(&b, "HTTP/1.0 %d %s\r\nContent-Type: application/json\r\nContent-Length: %d\r\n", rep.Status, http.StatusText(rep.Status), len(rep.Body))
	if rep.Time != "" {
		b.WriteString("X-Dmz-Time: " + rep.Time + "\r\n")
	}
	if rep.From != "" {
		b.WriteString("X-Dmz-From: " + rep.From + "\r\n")
	}
	if rep.Sig != "" {
		b.WriteString("X-Dmz-Sig: " + rep.Sig + "\r\n")
	}
	b.WriteString("\r\n")
	b.Write(rep.Body)
	_, _ = c.Write(b.Bytes())
}

// controlServer is the unix control socket (11.10.2): one JSON line in, one out, 5 s per connection.
type controlServer struct {
	ln net.Listener
	g  *ha.Guard
	wg sync.WaitGroup
}

func listenControl(path string, g *ha.Guard) (*controlServer, error) {
	_ = os.Remove(path)
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		ln.Close()
		return nil, err
	}
	s := &controlServer{ln: ln, g: g}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			s.wg.Add(1)
			go func() { defer s.wg.Done(); s.conn(c) }()
		}
	}()
	return s, nil
}

func (s *controlServer) close() {
	s.ln.Close()
	s.wg.Wait()
}

func (s *controlServer) conn(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	line, _ := bufio.NewReaderSize(io.LimitReader(c, ha.MaxBody), 4096).ReadBytes('\n')
	_, _ = c.Write(s.g.Control(line))
}
