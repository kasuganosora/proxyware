package main

import (
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

// The CLI exposes the same Advanced Repeat row as the GUI: -replay-count,
// -replay-interval and -replay-concurrency must reach Proxy.ReplayBatch and
// use the kernel's caps rather than their own. Flags are registered inside
// main(), so the wiring is checked against the real source (the same static
// approach cli_boundary_test.go uses for the system-proxy flags).
func TestReplayBatchFlagsAreDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"replay-count", "replay-interval", "replay-concurrency"} {
		if !strings.Contains(text, `flag.Int("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"ReplayCount: *replayCount", "ReplayInterval: *replayInterval",
		"ReplayConcurrency: *replayConcurrency", "proxy.ReplayBatch(spec, batch)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}

func TestReplayBatchFromCLIReachesKernel(t *testing.T) {
	store := capture.NewStore()
	store.Add(&capture.Record{
		Method: "GET", URL: "http://api.example.com/seed",
		Host: "api.example.com", Path: "/seed", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	proxy := capture.NewProxy("127.0.0.1:0", store)
	err := replayFromCLI(store, proxy, replayOptions{
		ID: 1, ReplayCount: 4, ReplayInterval: 5, ReplayConcurrency: 2,
	})
	if err != nil {
		t.Fatalf("advanced repeat failed: %v", err)
	}
	if store.Len() != 5 {
		t.Fatalf("advanced repeat produced %d sessions, want 5", store.Len())
	}
	for _, r := range store.Snapshot()[1:] {
		if r.Source != "replay" || r.ReplayOf != 1 || r.Status != "200" {
			t.Errorf("batch session #%d = %+v", r.ID, r)
		}
	}
}

func TestReplayBatchFromCLIRejectsCaps(t *testing.T) {
	store := capture.NewStore()
	store.Add(&capture.Record{
		Method: "GET", URL: "http://api.example.com/seed",
		Host: "api.example.com", Path: "/seed", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	proxy := capture.NewProxy("127.0.0.1:0", store)
	for _, opts := range []replayOptions{
		{ID: 1, ReplayCount: 101},
		{ID: 1, ReplayCount: 2, ReplayConcurrency: 17},
	} {
		if err := replayFromCLI(store, proxy, opts); err == nil {
			t.Errorf("accepted %+v", opts)
		}
	}
	if store.Len() != 1 {
		t.Errorf("invalid caps still sent requests: %d sessions", store.Len())
	}
}
