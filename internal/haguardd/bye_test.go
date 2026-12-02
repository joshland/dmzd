// SPDX-License-Identifier: GPL-2.0-only

package haguardd

import (
	"sync"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/ha/ll"
)

type sendRec struct {
	mu   sync.Mutex
	sent [][]byte
}

func (s *sendRec) Send(_ string, b []byte) error {
	s.mu.Lock()
	s.sent = append(s.sent, b)
	s.mu.Unlock()
	return nil
}
func (s *sendRec) Recv(time.Duration) ([]byte, string, error) { return nil, "", ll.ErrTimeout }
func (s *sendRec) Close() error                               { return nil }

// R-HA-42: the guard's knell goes out on every link-local path that has an open socket, three frames each, and a path without a socket is skipped.
func TestSendBye_RHA42_EveryOpenPathThreeFrames(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	mkPath := func(iface string, tr ll.Transport) *llPath {
		return &llPath{iface: iface, tr: tr, p: ll.NewPath(ll.Config{Key: key, Node: "a", Pair: "51", Iface: iface, Boot: 1})}
	}
	r1, r2 := &sendRec{}, &sendRec{}
	s := &llPaths{paths: []*llPath{mkPath("ha0", r1), mkPath("lan0", r2), mkPath("down0", nil)}}
	if n := s.SendBye("active", 4, "stop"); n != 2 {
		t.Fatalf("%d paths sent, want 2", n)
	}
	for name, r := range map[string]*sendRec{"ha0": r1, "lan0": r2} {
		if len(r.sent) != ll.ByeRepeat {
			t.Errorf("%s: %d frames, want %d", name, len(r.sent), ll.ByeRepeat)
			continue
		}
		f, err := ll.Decode(key, r.sent[0])
		if err != nil || f.Kind != ll.KindBye || f.Role != "active" || f.Epoch != 4 || f.Why != "stop" {
			t.Errorf("%s: %+v %v", name, f, err)
		}
	}
}
