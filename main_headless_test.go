package main

import (
	"errors"
	"os"
	"testing"
	"time"
)

// A supervised headless deployment must exit when the listener dies, even
// though nobody sends a signal and no traffic arrives.
func TestWaitHeadlessExitsOnServeFailure(t *testing.T) {
	boom := errors.New("accept tcp: use of closed network connection")
	ch := make(chan os.Signal, 1)
	start := time.Now()
	err := waitHeadless(ch, func() error { return boom }, 5*time.Millisecond)
	if !errors.Is(err, boom) {
		t.Fatalf("waitHeadless = %v, want %v", err, boom)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("headless exit took %s, polling is too slow", elapsed)
	}
}

// Ctrl+C is still the normal, clean shutdown path: no error, no exit code.
func TestWaitHeadlessStopsOnInterrupt(t *testing.T) {
	ch := make(chan os.Signal, 1)
	go func() {
		time.Sleep(10 * time.Millisecond)
		ch <- os.Interrupt
	}()
	err := waitHeadless(ch, func() error { return nil }, 5*time.Millisecond)
	if err != nil {
		t.Fatalf("interrupt reported as failure: %v", err)
	}
}

// A single check would be a race against Serve() publishing its error. Assert
// the loop really keeps polling until the failure becomes visible.
func TestWaitHeadlessKeepsPollingUntilFailureAppears(t *testing.T) {
	ch := make(chan os.Signal, 1)
	boom := errors.New("listener closed")
	calls := 0
	err := waitHeadless(ch, func() error {
		calls++
		if calls < 3 {
			return nil
		}
		return boom
	}, 2*time.Millisecond)
	if !errors.Is(err, boom) {
		t.Fatalf("waitHeadless = %v after %d polls, want %v", err, calls, boom)
	}
	if calls != 3 {
		t.Fatalf("poll count = %d, want 3", calls)
	}
}
