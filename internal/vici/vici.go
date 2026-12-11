// SPDX-License-Identifier: GPL-2.0-only

// Package vici is the small client of strongSwan's VICI socket that dmzd needs to read the state of its IPsec tunnels (R-IPSEC-16, R-IPSEC-17): a request, the
// events of a streamed command, and the message tree. It writes nothing but the one read-only command it is given.
package vici

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"time"
)

// Socket is where charon listens by default (Arch's build).
const Socket = "/run/charon.vici"

// Sockets are the places a distribution's charon listens: the default, and Fedora's build (/run/strongswan/charon.vici). R-IPSEC-16, report-126.
var Sockets = []string{Socket, "/run/strongswan/charon.vici"}

// Find is the first of Sockets that exists under root ("" or "/" is the host), else the default: the one charon on the host listens on one of them.
func Find(root string) string {
	r := strings.TrimRight(root, "/")
	for _, s := range Sockets {
		if _, err := os.Stat(r + s); err == nil {
			return r + s
		}
	}
	return r + Socket
}

// Packet types (strongSwan's vici README).
const (
	cmdRequest    = 0
	cmdResponse   = 1
	cmdUnknown    = 2
	eventRegister = 3
	// 4 is EVENT_UNREGISTER, which dmzd does not send
	eventConfirm = 5
	eventUnknown = 6
	event        = 7
)

// Message element types.
const (
	sectionStart = 1
	sectionEnd   = 2
	keyValue     = 3
	listStart    = 4
	listItem     = 5
	listEnd      = 6
)

// Node is a message or a section of one: values by key, lists by key and the named sections in order.
type Node struct {
	Name     string
	Values   map[string]string
	Lists    map[string][]string
	Sections []*Node
}

func newNode(name string) *Node {
	return &Node{Name: name, Values: map[string]string{}, Lists: map[string][]string{}}
}

// Section is the first section of that name, or nil.
func (n *Node) Section(name string) *Node {
	for _, s := range n.Sections {
		if s.Name == name {
			return s
		}
	}
	return nil
}

// Int reads a numeric value; 0 when absent or not a number.
func (n *Node) Int(key string) int64 {
	v, _ := strconv.ParseInt(n.Values[key], 10, 64)
	return v
}

// Parse reads the elements of a message.
func Parse(b []byte) (*Node, error) {
	root := newNode("")
	stack := []*Node{root}
	var list string
	inList := false
	i := 0
	str8 := func() (string, error) {
		if i >= len(b) || i+1+int(b[i]) > len(b) {
			return "", errors.New("vici: short name")
		}
		s := string(b[i+1 : i+1+int(b[i])])
		i += 1 + int(b[i])
		return s, nil
	}
	str16 := func() (string, error) {
		if i+2 > len(b) {
			return "", errors.New("vici: short value")
		}
		n := int(binary.BigEndian.Uint16(b[i:]))
		if i+2+n > len(b) {
			return "", errors.New("vici: short value")
		}
		s := string(b[i+2 : i+2+n])
		i += 2 + n
		return s, nil
	}
	for i < len(b) {
		t := b[i]
		i++
		cur := stack[len(stack)-1]
		switch t {
		case sectionStart:
			name, err := str8()
			if err != nil {
				return nil, err
			}
			s := newNode(name)
			cur.Sections = append(cur.Sections, s)
			stack = append(stack, s)
		case sectionEnd:
			if len(stack) == 1 {
				return nil, errors.New("vici: unbalanced section end")
			}
			stack = stack[:len(stack)-1]
		case keyValue:
			k, err := str8()
			if err != nil {
				return nil, err
			}
			v, err := str16()
			if err != nil {
				return nil, err
			}
			cur.Values[k] = v
		case listStart:
			k, err := str8()
			if err != nil {
				return nil, err
			}
			list, inList = k, true
			cur.Lists[k] = nil
		case listItem:
			v, err := str16()
			if err != nil {
				return nil, err
			}
			if !inList {
				return nil, errors.New("vici: list item outside a list")
			}
			cur.Lists[list] = append(cur.Lists[list], v)
		case listEnd:
			inList = false
		default:
			return nil, fmt.Errorf("vici: unknown element type %d", t)
		}
	}
	if len(stack) != 1 {
		return nil, errors.New("vici: unterminated section")
	}
	return root, nil
}

// Client is one connection to charon.
type Client struct {
	c net.Conn
	r *bufio.Reader
}

// Dial opens the socket (a path, or unix://path as swanctl's --uri).
func Dial(path string, timeout time.Duration) (*Client, error) {
	if len(path) > 7 && path[:7] == "unix://" {
		path = path[7:]
	}
	c, err := net.DialTimeout("unix", path, timeout)
	if err != nil {
		return nil, err
	}
	_ = c.SetDeadline(time.Now().Add(timeout))
	return &Client{c: c, r: bufio.NewReader(c)}, nil
}

// Close ends the connection.
func (c *Client) Close() error { return c.c.Close() }

func (c *Client) send(t byte, name string, body []byte) error {
	p := []byte{t}
	if name != "" {
		p = append(p, byte(len(name)))
		p = append(p, name...)
	}
	p = append(p, body...)
	hdr := make([]byte, 4)
	binary.BigEndian.PutUint32(hdr, uint32(len(p)))
	_, err := c.c.Write(append(hdr, p...))
	return err
}

func (c *Client) recv() (byte, []byte, error) {
	hdr := make([]byte, 4)
	if _, err := io.ReadFull(c.r, hdr); err != nil {
		return 0, nil, err
	}
	n := binary.BigEndian.Uint32(hdr)
	if n == 0 || n > 1<<24 {
		return 0, nil, fmt.Errorf("vici: bad packet length %d", n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(c.r, b); err != nil {
		return 0, nil, err
	}
	return b[0], b[1:], nil
}

// Stream runs a command that answers with events (list-sas answers with list-sa events) and returns the message of each event, in order.
func (c *Client) Stream(cmd, ev string) ([]*Node, error) {
	if err := c.send(eventRegister, ev, nil); err != nil {
		return nil, err
	}
	t, _, err := c.recv()
	if err != nil {
		return nil, err
	}
	if t == eventUnknown {
		return nil, fmt.Errorf("vici: charon does not know the event %s", ev)
	}
	if t != eventConfirm {
		return nil, fmt.Errorf("vici: unexpected packet type %d", t)
	}
	if err := c.send(cmdRequest, cmd, nil); err != nil {
		return nil, err
	}
	var out []*Node
	for {
		t, b, err := c.recv()
		if err != nil {
			return nil, err
		}
		switch t {
		case event:
			if len(b) < 1 || 1+int(b[0]) > len(b) {
				return nil, errors.New("vici: short event")
			}
			n, err := Parse(b[1+int(b[0]):])
			if err != nil {
				return nil, err
			}
			out = append(out, n)
		case cmdResponse:
			return out, nil
		case cmdUnknown:
			return nil, fmt.Errorf("vici: charon does not know the command %s", cmd)
		default:
			return nil, fmt.Errorf("vici: unexpected packet type %d", t)
		}
	}
}
