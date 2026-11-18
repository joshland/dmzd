// SPDX-License-Identifier: GPL-2.0-only

package webbs

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"
)

// R-WEB-25: a pairing channel that could not start is tried again by itself and starts when the cause is gone; it says so once and stops trying.
func TestPairRetry_RWEB25_StartsWhenTheAddressAppears(t *testing.T) {
	var calls, up atomic.Int32
	start := func() error {
		if calls.Add(1) < 3 {
			return errors.New("ens19: no IPv6 link-local address")
		}
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	done := make(chan struct{})
	go func() {
		retryPairing(ctx, start, 5*time.Millisecond, nil, func() { up.Add(1) })
		close(done)
	}()
	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("the retry did not finish after the start succeeded")
	}
	if calls.Load() != 3 || up.Load() != 1 {
		t.Errorf("start called %d times (want 3), announced %d times (want 1)", calls.Load(), up.Load())
	}
}

// R-WEB-25: Check again does not wait for the interval; the loop ends when the program does, without announcing anything.
func TestPairRetry_RWEB25_RecheckIsImmediate(t *testing.T) {
	var calls atomic.Int32
	ready := make(chan struct{}, 1)
	start := func() error {
		if calls.Add(1) == 1 {
			return errors.New("down")
		}
		ready <- struct{}{}
		return nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	re := make(chan struct{}, 1)
	var up atomic.Int32
	go retryPairing(ctx, start, time.Hour, re, func() { up.Add(1) })
	re <- struct{}{} // the first Check again: the start still fails
	for calls.Load() < 1 {
		time.Sleep(time.Millisecond)
	}
	re <- struct{}{} // the second: it works now, long before the hour is up
	select {
	case <-ready:
	case <-time.After(3 * time.Second):
		t.Fatal("Check again did not run the start at once")
	}
	cancel()
	// a cancelled context ends a loop that is still waiting
	var n atomic.Int32
	ctx2, cancel2 := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		retryPairing(ctx2, func() error { n.Add(1); return errors.New("x") }, time.Hour, nil, func() { up.Add(100) })
		close(done)
	}()
	cancel2()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("the loop ignored the cancelled context")
	}
	if up.Load() > 1 {
		t.Errorf("announced %d times", up.Load())
	}
}
