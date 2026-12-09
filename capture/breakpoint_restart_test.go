package capture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

// The GUI has a start/stop toggle (and a "重新启动" state after a Serve
// failure), so Stop -> Start is a real operator path, not just a test trick.
// Stop closes the BreakpointManager to unblock paused handlers; before the
// fix, Start never reopened it and every breakpoint silently stopped firing.
func TestBreakpointsSurviveProxyRestart(t *testing.T) {
	p, store := newLoopbackProxy(t)
	p.Breakpoints.SetTimeout(4 * time.Second)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin reached")
	}))
	defer origin.Close()
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "重启后仍暂停", Enabled: true, Phase: BreakRequest, Path: "/restart",
	}); err != nil {
		t.Fatal(err)
	}

	// requestAndResolve drives real traffic through the current listener and
	// reports whether the breakpoint paused it. A closed manager lets the
	// request through immediately, so "not paused" is the failure mode.
	requestAndResolve := func(label string) bool {
		proxyURL, err := url.Parse("http://" + p.ListenAddr())
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   5 * time.Second,
		}
		done := make(chan error, 1)
		go func() {
			resp, err := client.Get(origin.URL + "/restart")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			done <- err
		}()
		paused := false
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if p.Breakpoints.PendingCount() > 0 {
				paused = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if paused {
			for _, pend := range p.Breakpoints.PendingList() {
				p.Breakpoints.Resolve(pend.ID, BreakContinue, BreakEdit{})
			}
		}
		select {
		case err := <-done:
			if err != nil {
				t.Fatalf("%s: request through proxy failed: %v", label, err)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("%s: request never completed", label)
		}
		return paused
	}

	if !requestAndResolve("before restart") {
		t.Fatal("breakpoint did not pause the first request")
	}
	if err := p.Stop(); err != nil {
		t.Fatal(err)
	}
	if err := p.Start(); err != nil {
		t.Fatal(err)
	}
	if got := p.Breakpoints.Timeout(); got != 4*time.Second {
		t.Errorf("timeout changed across restart: %v", got)
	}
	if len(p.Breakpoints.List()) != 1 {
		t.Fatal("breakpoint rules were lost across restart")
	}
	if !requestAndResolve("after restart") {
		t.Fatal("breakpoint stopped firing after Stop -> Start")
	}
	recs := store.Snapshot()
	if len(recs) != 2 {
		t.Fatalf("expected 2 captured sessions, got %d", len(recs))
	}
	for i, r := range recs {
		if r.Breakpoint != "重启后仍暂停" {
			t.Errorf("session %d has Breakpoint=%q", i, r.Breakpoint)
		}
	}
}

// Reopen must keep the pause ID sequence: reusing "pause-1" would let a
// late Resolve from the pre-restart editor hit a different paused exchange.
func TestBreakpointReopenKeepsPauseIDSequence(t *testing.T) {
	m := NewBreakpointManager()
	m.SetTimeout(3 * time.Second)
	if _, err := m.Upsert(BreakpointRule{Name: "b", Enabled: true, Phase: BreakRequest}); err != nil {
		t.Fatal(err)
	}
	req := mustRequest(t, "http://example.com/one")
	waitPending := func() []PendingBreak {
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			if got := m.PendingList(); len(got) > 0 {
				return got
			}
			time.Sleep(5 * time.Millisecond)
		}
		return nil
	}
	go func() { _, _, _ = m.Intercept("request", 1, req, nil, nil) }()
	first := waitPending()
	if len(first) != 1 {
		t.Fatalf("no pending exchange: %+v", first)
	}
	m.Close()
	m.Reopen()
	go func() { _, _, _ = m.Intercept("request", 2, req, nil, nil) }()
	second := waitPending()
	if len(second) != 1 {
		t.Fatal("Reopen did not make Intercept usable again")
	}
	if second[0].ID == first[0].ID {
		t.Fatalf("pause ID reused after reopen: %q", second[0].ID)
	}
	m.Close()
}
