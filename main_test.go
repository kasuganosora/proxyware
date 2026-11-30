package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxyware-lite/capture"
)

func TestReplayFromCLIUsesSpecifiedRequest(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write([]byte(strings.Join([]string{
			r.Method, r.URL.RequestURI(), r.Header.Get("X-Specified"), string(body),
		}, "|")))
	}))
	defer origin.Close()

	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	store.Add(&capture.Record{
		Method: "GET", URL: "http://captured.example.com/original",
		Host: "captured.example.com", Path: "/original", Scheme: "http",
		Status: "200", Source: "proxy", ReqRaw: []byte("captured-body"),
		ReqHeaders: []capture.Header{{Key: "X-Specified", Value: "from-capture"}},
	})

	err := replayFromCLI(store, proxy, replayOptions{
		ID: 1, Method: "PATCH", URL: origin.URL + "/specified", Body: "cli-body",
	})
	if err != nil {
		t.Fatalf("replayFromCLI: %v", err)
	}
	if store.Len() != 2 {
		t.Fatalf("expected exactly one replay session, store has %d", store.Len())
	}
	rec := store.Snapshot()[1]
	if rec.Status != "200" || rec.ReplayOf != 1 {
		t.Errorf("status / provenance = %q / %d", rec.Status, rec.ReplayOf)
	}
	for _, want := range []string{"PATCH", "/specified", "from-capture", "cli-body"} {
		if !strings.Contains(rec.RespBody, want) {
			t.Errorf("origin did not see %q: %q", want, rec.RespBody)
		}
	}
	if strings.Contains(rec.RespBody, "/original") || strings.Contains(rec.RespBody, "captured-body") {
		t.Errorf("CLI still replayed the unmodified request: %q", rec.RespBody)
	}
}

func TestReplayFromCLIDefaultsToEchoOriginAndKeepsPath(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	store.Add(&capture.Record{
		Method: "GET", URL: "http://captured.example.com/kept-path",
		Host: "captured.example.com", Path: "/kept-path", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	if err := replayFromCLI(store, proxy, replayOptions{ID: 1}); err != nil {
		t.Fatalf("replayFromCLI: %v", err)
	}
	rec := store.Snapshot()[1]
	if rec.Status != "200" {
		t.Fatalf("echo origin did not answer: status=%q err=%q", rec.Status, rec.Err)
	}
	if !strings.Contains(rec.RespBody, "/kept-path") {
		t.Errorf("the captured path was lost: %q", rec.RespBody)
	}
	if rec.ReplayOf != 1 {
		t.Errorf("ReplayOf = %d, want 1", rec.ReplayOf)
	}
}

func TestReplayFromCLIRejectsUnknownAndTunnel(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := replayFromCLI(store, proxy, replayOptions{ID: 42}); err == nil ||
		!strings.Contains(err.Error(), "找不到会话") {
		t.Errorf("unknown ID error = %v", err)
	}
	store.Add(&capture.Record{
		Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true,
		Status: "TUNNEL", Source: "proxy",
	})
	if err := replayFromCLI(store, proxy, replayOptions{ID: 1}); err == nil ||
		!strings.Contains(err.Error(), "无法回放") {
		t.Errorf("tunnel error = %v", err)
	}
	if store.Len() != 1 {
		t.Errorf("rejected replays created sessions: %d", store.Len())
	}
}

// applyStoreOptions is the CLI wiring for the second-layer persistence API.
// It must apply all three flags together and fail loudly on a bad import.
func TestApplyStoreOptions(t *testing.T) {
	dir := t.TempDir()
	src := capture.NewStore()
	src.Add(&capture.Record{
		Method: "GET", URL: "http://api.example.com/saved",
		Host: "api.example.com", Path: "/saved", Scheme: "http",
		Status: "200", Source: "proxy", RespBody: "saved-body",
	})
	exportPath := filepath.Join(dir, "export.json")
	if _, err := src.ExportJSON(exportPath); err != nil {
		t.Fatalf("export fixture: %v", err)
	}

	store := capture.NewStore()
	autoPath := filepath.Join(dir, "auto.json")
	if err := applyStoreOptions(store, storeOptions{
		MaxSessions: 25, AutoSave: true, Import: exportPath, SessionFile: autoPath,
	}); err != nil {
		t.Fatalf("applyStoreOptions: %v", err)
	}
	if store.MaxSessions() != 25 {
		t.Errorf("MaxSessions = %d, want 25", store.MaxSessions())
	}
	if store.Len() != 1 {
		t.Errorf("imported sessions = %d, want 1", store.Len())
	}
	if store.AutoSavePath() != autoPath {
		t.Errorf("auto-save path = %q, want %q", store.AutoSavePath(), autoPath)
	}
	if _, err := os.Stat(autoPath); err != nil {
		t.Errorf("auto-save did not write an immediate snapshot: %v", err)
	}
	// A subsequent capture must persist without any GUI involvement.
	store.Add(&capture.Record{Method: "GET", Source: "proxy"})
	data, err := os.ReadFile(autoPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "saved-body") {
		t.Errorf("snapshot lost imported content: %s", data)
	}

	bad := capture.NewStore()
	if err := applyStoreOptions(bad, storeOptions{
		Import: filepath.Join(dir, "missing.json"),
	}); err == nil {
		t.Error("missing import file was not reported")
	}
}

// -check used to demand 6 sessions unconditionally, which made a legitimate
// -max-sessions 3 smoke test fail even though the pipeline worked.
func TestRunCheckRespectsMaxSessions(t *testing.T) {
	store := capture.NewStore()
	store.SetMaxSessions(3)
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy.Start: %v", err)
	}
	defer proxy.Stop()
	if code := runCheck(store, proxy, replayOptions{}); code != 0 {
		t.Errorf("runCheck with max-sessions=3 returned %d", code)
	}
	if got := store.Len(); got != 3 {
		t.Errorf("retained sessions = %d, want 3", got)
	}
}

// -replay-url replaces the target, so the captured Host header must be
// dropped rather than sent to the new origin.
func TestReplayFromCLIClearsStaleHost(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "host="+r.Host)
	}))
	defer origin.Close()

	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	store.Add(&capture.Record{
		Method: "GET", URL: "http://captured.example.com/original",
		Host: "captured.example.com", Path: "/original", Scheme: "http",
		Status: "200", Source: "proxy",
	})
	want := "host=" + strings.TrimPrefix(origin.URL, "http://")
	if err := replayFromCLI(store, proxy, replayOptions{
		ID: 1, URL: origin.URL + "/specified",
	}); err != nil {
		t.Fatalf("replayFromCLI: %v", err)
	}
	rec := store.Snapshot()[1]
	if !strings.Contains(rec.RespBody, want) {
		t.Errorf("origin saw %q, want %q", rec.RespBody, want)
	}
	if strings.Contains(rec.RespBody, "captured.example.com") {
		t.Errorf("stale Host header reached the new origin: %q", rec.RespBody)
	}
}
