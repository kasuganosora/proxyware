package capture

import (
	"testing"
	"time"
)

func waitForServeExit(t *testing.T, p *Proxy) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for p.Running() && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if p.Running() {
		t.Fatal("Serve() did not notice the listener was closed")
	}
	// Give the goroutine a chance to publish the error after flipping running.
	deadline = time.Now().Add(time.Second)
	for p.ServeError() == nil && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
}

// A listener can disappear without Stop() being called (OS reclaims the
// descriptor, something closes it out of band). The goroutine used to swallow
// Serve()'s error, leaving Running() true and the GUI claiming 监听中.
func TestServeErrorRecordedOnUnexpectedListenerClose(t *testing.T) {
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	defer p.Stop()
	if got := p.ListenAddr(); got == "127.0.0.1:0" {
		t.Fatal("listener did not bind to a real port")
	}
	if p.ServeError() != nil {
		t.Fatal("fresh proxy already has a serve error")
	}

	p.mu.Lock()
	ln := p.ln
	p.mu.Unlock()
	if err := ln.Close(); err != nil {
		t.Fatalf("close listener: %v", err)
	}
	waitForServeExit(t, p)

	err := p.ServeError()
	if err == nil {
		t.Fatal("unexpected Serve() exit was swallowed")
	}
	if got := p.ListenAddr(); got != "127.0.0.1:0" {
		t.Fatalf("stale listener still advertised: %s", got)
	}

	// A restart must clear the failure and produce a working listener again.
	if err := p.Start(); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if p.ServeError() != nil {
		t.Fatalf("restart kept the old serve error: %v", p.ServeError())
	}
	if !p.Running() {
		t.Fatal("restart did not mark running")
	}
	if got := p.ListenAddr(); got == "127.0.0.1:0" {
		t.Fatal("restart did not bind a new port")
	}
}

func TestServeErrorNotSetOnDeliberateStop(t *testing.T) {
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	if err := p.Start(); err != nil {
		t.Fatalf("start: %v", err)
	}
	if err := p.Stop(); err != nil {
		t.Fatalf("stop: %v", err)
	}
	// Serve() returns http.ErrServerClosed after Close(); that is expected.
	time.Sleep(30 * time.Millisecond)
	if err := p.ServeError(); err != nil {
		t.Fatalf("deliberate stop reported as failure: %v", err)
	}
}
