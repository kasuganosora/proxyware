package capture

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRawBytesCapturedAndDetached(t *testing.T) {
	p, store := newLoopbackProxy(t)
	payload := []byte{0x00, 0x1b, 'A', 0xff, '\n', 0x7f, 'Z'}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer origin.Close()

	resp, err := clientThrough(t, p).Get(origin.URL + "/binary")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 session, got %d", len(recs))
	}
	if !bytes.Equal(recs[0].RespRaw, payload) {
		t.Errorf("RespRaw = % X, want % X", recs[0].RespRaw, payload)
	}
	if recs[0].RespBody == string(payload) {
		t.Error("sanitized text view should not contain raw control bytes")
	}
	// The snapshot must own its raw slice; a hex editor mutating it cannot
	// corrupt the store.
	recs[0].RespRaw[0] = 0xAA
	again, _ := store.Get(1)
	if again.RespRaw[0] != 0x00 {
		t.Errorf("snapshot shares raw memory with the store: % X", again.RespRaw)
	}
}

func TestReplayUsesEditedBodyAndCreatesNewSession(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write(body)
	}))
	defer origin.Close()

	resp, err := clientThrough(t, p).Post(origin.URL+"/echo", "text/plain", strings.NewReader("original"))
	if err != nil {
		t.Fatalf("POST through proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 captured session, got %d", len(recs))
	}
	edited := []byte("EDITED-BY-HEXVIEW")
	id, err := p.Replay(recs[0], edited)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	if store.Len() != 2 {
		t.Fatalf("replay should add exactly one session, store has %d", store.Len())
	}
	replayed, ok := store.Get(id)
	if !ok {
		t.Fatalf("replayed session %d missing", id)
	}
	if replayed.Source != "replay" {
		t.Errorf("Source = %q, want replay", replayed.Source)
	}
	if !bytes.Equal(replayed.ReqRaw, edited) {
		t.Errorf("replayed request body = %q, want %q", replayed.ReqRaw, edited)
	}
	if !strings.Contains(replayed.RespBody, "EDITED-BY-HEXVIEW") {
		t.Errorf("replayed response did not echo the edited body: %q", replayed.RespBody)
	}
	if replayed.Status != "200" {
		t.Errorf("replayed status = %q, want 200", replayed.Status)
	}
}

func TestReplayRejectsTunnelSession(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	_, err := p.Replay(Record{Tunnel: true, Method: "CONNECT", Host: "example.com:443"}, nil)
	if err == nil {
		t.Fatal("replaying an undecrypted CONNECT tunnel should fail")
	}
	if !strings.Contains(err.Error(), "无法重放") {
		t.Errorf("unhelpful error: %v", err)
	}
}

func TestExportJSONContents(t *testing.T) {
	store := NewStore()
	store.Add(&Record{
		Method: "POST", Host: "example.com", Path: "/api", Scheme: "http",
		Status: "200", Reason: "OK", Source: "proxy",
		ReqRaw: []byte{0xDE, 0xAD}, RespRaw: []byte{0xBE, 0xEF},
		ReqBody: "..", RespBody: "..",
		ReqHeaders: []Header{{Key: "Content-Type", Value: "text/plain"}},
	})
	store.Add(&Record{Method: "CONNECT", Tunnel: true, Status: "TUNNEL", Source: "proxy"})

	path := filepath.Join(t.TempDir(), "sessions.json")
	n, err := store.ExportJSON(path)
	if err != nil {
		t.Fatalf("export: %v", err)
	}
	if n != 2 {
		t.Errorf("exported %d sessions, want 2", n)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []map[string]any
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatalf("exported file is not JSON: %v", err)
	}
	if len(parsed) != 2 {
		t.Fatalf("parsed %d sessions, want 2", len(parsed))
	}
	if parsed[0]["request_hex"] != "dead" || parsed[0]["response_hex"] != "beef" {
		t.Errorf("hex fields wrong: %v / %v", parsed[0]["request_hex"], parsed[0]["response_hex"])
	}
	if parsed[1]["tunnel"] != true {
		t.Error("tunnel flag was not exported")
	}
}
