// SPDX-License-Identifier: GPL-2.0-only

package main

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ashbyte.com/Firewallers/dmzd/internal/lease"
	"git.ashbyte.com/Firewallers/dmzd/internal/witness"
)

// R-SW-29 (contract 9.13): `dmzd-witness watch` is the node's side of the notice and the hello: it probes the witness to learn its boot, listens, checks each datagram with the
// freshness rule and prints a verdict per frame. A real server stops with a planned intent and the watcher prints the verified notice with its cause and back time.
func TestWatch_RSW29_VerifiesTheNoticeAndTheHello(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "witness.key")
	_ = os.WriteFile(keyPath, []byte("rig-witness-key-0123456789abcdef0123456789abcdef\n"), 0o600)
	key := []byte("rig-witness-key-0123456789abcdef0123456789abcdef")

	free, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	watchAddr := free.LocalAddr().String()
	_, portStr, _ := net.SplitHostPort(watchAddr)
	port := 0
	for _, c := range portStr {
		port = port*10 + int(c-'0')
	}
	free.Close() // the port is free again for the watcher

	intent := filepath.Join(dir, "intent.json")
	s, err := witness.NewServerConfig(witness.Config{Pair: "10", Name: "w", Keys: [][]byte{key}, IntentPath: intent, PeersPath: filepath.Join(dir, "peers.json"),
		L: lease.DefaultL, G: lease.DefaultG})
	if err != nil {
		t.Fatal(err)
	}
	s.Logf = nil
	s.NodePort = port
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Skip("no loopback UDP")
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, pc) }()

	var out, errb bytes.Buffer
	finished := make(chan int, 1)
	go func() {
		finished <- run([]string{"watch", "--listen", watchAddr, "--pair", "10", "--key-file", keyPath, "--probe", pc.LocalAddr().String(), "--node", "sa-a", "--count", "1", "--timeout", "10s"}, &out, &errb)
	}()
	// wait until the watcher has probed (the witness has learned its address: the probe came from 127.0.0.1), then stop the witness with a planned intent
	for i := 0; i < 100 && s.Status().Peers["sa-a"] == ""; i++ {
		time.Sleep(20 * time.Millisecond)
	}
	if s.Status().Peers["sa-a"] == "" {
		t.Fatal("the witness never learned the watcher's address")
	}
	time.Sleep(100 * time.Millisecond) // the watcher is listening by now
	if err := witness.WriteIntent(intent, witness.Intent{Why: "maintenance", BackMS: 600000}); err != nil {
		t.Fatal(err)
	}
	cancel()
	<-done
	select {
	case rc := <-finished:
		if rc != 0 {
			t.Fatalf("watch rc %d out %q err %q", rc, out.String(), errb.String())
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the watcher saw nothing")
	}
	for _, want := range []string{`"verdict":"ok"`, `"kind":"notice"`, `"cause":"shutdown-planned"`, `"mode":"faulted"`, `"back_ms":600000`} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("no %s in %q", want, out.String())
		}
	}
	if rc := run([]string{"watch"}, &out, &errb); rc != 2 {
		t.Errorf("watch without --pair: rc %d", rc)
	}
}
