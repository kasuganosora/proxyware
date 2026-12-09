package panel

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	localcapture "proxyware/capture"

)

// The toolbar start/stop toggle is the operator path that used to kill all
// breakpoints: Stop() closes the manager, Start() did not reopen it. This
// drives the real button and real proxied traffic across that boundary.
func TestToolbarRestartKeepsBreakpointsAlive(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	c.proxy.Breakpoints.SetTimeout(4 * time.Second)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	defer origin.Close()
	if _, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "工具栏重启", Enabled: true, Phase: localcapture.BreakRequest, Path: "/toggle",
	}); err != nil {
		t.Fatal(err)
	}

	requestAndResolve := func(label string) {
		t.Helper()
		proxyURL, err := url.Parse("http://" + c.proxy.ListenAddr())
		if err != nil {
			t.Fatal(err)
		}
		client := &http.Client{
			Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
			Timeout:   5 * time.Second,
		}
		done := make(chan error, 1)
		go func() {
			resp, err := client.Get(origin.URL + "/toggle")
			if err == nil {
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			}
			done <- err
		}()
		paused := false
		deadline := time.Now().Add(1500 * time.Millisecond)
		for time.Now().Before(deadline) {
			if c.proxy.Breakpoints.PendingCount() > 0 {
				paused = true
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if !paused {
			t.Errorf("%s: breakpoint did not pause the request", label)
		} else {
			for _, p := range c.proxy.Breakpoints.PendingList() {
				c.proxy.Breakpoints.Resolve(p.ID, localcapture.BreakContinue, localcapture.BreakEdit{})
			}
		}
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("%s: request failed: %v", label, err)
			}
		case <-time.After(5 * time.Second):
			t.Errorf("%s: request never completed", label)
		}
	}

	requestAndResolve("before toggle")
	// Stop, then Start through the same button.
	clickButton(t, c, c.toggleBtn.ElementID())
	if c.proxy.Running() {
		t.Fatal("stop click did not stop the proxy")
	}
	clickButton(t, c, c.toggleBtn.ElementID())
	if !c.proxy.Running() {
		t.Fatal("start click did not restart the proxy")
	}
	requestAndResolve("after toggle restart")

	recs := c.store.Snapshot()
	if len(recs) != 2 {
		t.Fatalf("captured %d sessions, want 2", len(recs))
	}
	for i, r := range recs {
		if r.Breakpoint != "工具栏重启" {
			t.Errorf("session %d Breakpoint=%q", i, r.Breakpoint)
		}
	}
}
