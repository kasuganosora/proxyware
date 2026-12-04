package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Auto-save runs on proxy goroutines and manual export on a GUI goroutine;
// both may target the same path. These cases guard the file layer and the
// store's replacement semantics found in the cross-project review.

// A "..." placeholder row has no response yet. Persisting it would leave a
// permanently unfinished session in the log if the process exits mid-flight.
func TestReviewAutoSaveSkipsPendingRecords(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auto.json")
	s := NewStore()
	if err := s.EnableAutoSave(path); err != nil {
		t.Fatal(err)
	}
	id := s.Add(&Record{Method: "POST", Status: "...", Source: "proxy",
		ReqRaw: []byte("pending-body")})
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "[]" {
		t.Errorf("pending row was persisted: %s", data)
	}
	s.Complete(id, func(r *Record) {
		r.Status = "200"
		r.RespBody = "done"
	})
	// Auto-save is coalesced; flush before reading the file.
	if err := s.FlushAutoSave(); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "done") {
		t.Errorf("completed row was not persisted: %s", data)
	}
}

// Restore must parse the whole file before replacing anything: a corrupt or
// missing file used to Clear() the live sessions first.
func TestReviewRestoreFailureKeepsSessions(t *testing.T) {
	dir := t.TempDir()
	s := NewStore()
	s.Add(&Record{Method: "GET", Status: "200", RespBody: "live-session", Source: "proxy"})

	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`[{"response_hex":"zz"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{bad, filepath.Join(dir, "missing.json")} {
		if _, err := s.Restore(path); err == nil {
			t.Errorf("Restore(%q) accepted a broken file", path)
		}
		if s.Len() != 1 {
			t.Fatalf("Restore(%q) wiped the live sessions: len=%d", path, s.Len())
		}
	}
	if got, ok := s.Get(1); !ok || got.RespBody != "live-session" {
		t.Errorf("live session changed: %+v ok=%v", got, ok)
	}
}

// Restore is a replacement, so exported #IDs must survive it and the next
// capture must not reuse an ID that is already in the log.
func TestReviewRestorePreservesExportedIDs(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "saved.json")
	src := NewStore()
	src.Add(&Record{Method: "GET", Status: "200", RespBody: "first", Source: "proxy"})
	src.Add(&Record{Method: "POST", Status: "201", RespBody: "second", Source: "proxy"})
	if _, err := src.ExportJSON(path); err != nil {
		t.Fatal(err)
	}
	fresh := NewStore()
	if n, err := fresh.Restore(path); err != nil || n != 2 {
		t.Fatalf("Restore n=%d err=%v", n, err)
	}
	snap := fresh.Snapshot()
	if snap[0].ID != 1 || snap[1].ID != 2 || snap[1].RespBody != "second" {
		t.Fatalf("exported IDs lost: %+v / %+v", snap[0], snap[1])
	}
	fresh.Add(&Record{Method: "GET", Status: "200", Source: "proxy"})
	if got := fresh.Snapshot()[2].ID; got != 3 {
		t.Errorf("new session reused an existing ID: %d", got)
	}
}

// A reader must never observe a half-written document while auto-save and a
// manual export are writing the same path concurrently.
func TestReviewConcurrentWritesNeverExposePartialJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "auto.json")
	s := NewStore()
	if err := s.EnableAutoSave(path); err != nil {
		t.Fatal(err)
	}
	errCh := make(chan string, 1)
	report := func(format string, args ...any) {
		select {
		case errCh <- fmt.Sprintf(format, args...):
		default:
		}
	}
	stop := make(chan struct{})
	var reader sync.WaitGroup
	reader.Add(1)
	go func() {
		defer reader.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			data, err := os.ReadFile(path)
			if err != nil {
				report("read failed: %v", err)
				continue
			}
			var v []map[string]any
			if err := json.Unmarshal(data, &v); err != nil {
				report("partial JSON (%d bytes): %v", len(data), err)
			}
		}
	}()

	payload := strings.Repeat("payload-", 512)
	var writers sync.WaitGroup
	for i := 0; i < 6; i++ {
		writers.Add(1)
		go func() {
			defer writers.Done()
			for j := 0; j < 25; j++ {
				s.Add(&Record{Method: "GET", Status: "200", Source: "proxy",
					RespBody: payload, ReqRaw: []byte(payload), RespRaw: []byte(payload)})
				if _, err := s.ExportJSON(path); err != nil {
					report("export failed: %v", err)
				}
			}
		}()
	}
	writers.Wait()
	close(stop)
	reader.Wait()
	select {
	case msg := <-errCh:
		t.Errorf("concurrent writers exposed a broken file: %s", msg)
	default:
	}
}

// Atomic replacement must also be used by the other exporters, and no temp
// file may leak into the target directory.
func TestReviewExportsLeaveNoTempFiles(t *testing.T) {
	dir := t.TempDir()
	s := NewStore()
	s.Add(&Record{Method: "GET", URL: "http://api.example.com/saved",
		Host: "api.example.com", Path: "/saved", Scheme: "http",
		Status: "200", Source: "proxy", RespRaw: []byte("ok")})
	for _, path := range []string{
		filepath.Join(dir, "s.json"), filepath.Join(dir, "s.har"),
		filepath.Join(dir, "s.sh"),
	} {
		var err error
		switch {
		case strings.HasSuffix(path, ".json"):
			_, err = s.ExportJSON(path)
		case strings.HasSuffix(path, ".har"):
			_, err = s.ExportHAR(path)
		default:
			_, err = s.ExportCurl(path, nil)
		}
		if err != nil {
			t.Fatalf("export %s: %v", path, err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Errorf("export %s missing: %v", path, err)
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 3 {
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Errorf("temp file leaked: %s", e.Name())
			}
		}
		t.Errorf("unexpected directory contents: %d entries", len(entries))
	}
}

// A nil body on ReplayID means "reuse the captured bytes", not "send no
// body": the context-menu replay used to silently drop POST/PUT payloads.
func TestReviewReplayIDNilBodyKeepsCapturedBody(t *testing.T) {
	origin := echoOrigin(t)
	defer origin.Close()
	host := strings.TrimPrefix(origin.URL, "http://")
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	store.Add(&Record{
		Method: "POST", URL: origin.URL + "/kept", Host: host, Path: "/kept",
		Scheme: "http", Status: "200", Source: "proxy",
		ReqRaw: []byte("original-body"), ReqBody: "original-body",
	})
	id, err := p.ReplayID(1, nil)
	if err != nil {
		t.Fatalf("ReplayID: %v", err)
	}
	rec, ok := store.Get(id)
	if !ok {
		t.Fatal("replay session missing")
	}
	if string(rec.ReqRaw) != "original-body" {
		t.Errorf("stored request body = %q", rec.ReqRaw)
	}
	if !strings.Contains(rec.RespBody, "body=original-body") {
		t.Errorf("origin did not receive the captured body: %q", rec.RespBody)
	}
}

// A Host override becomes req.Host verbatim, so it must be validated before
// any network I/O just like the header names are.
func TestReviewReplaySpecValidateRejectsMaliciousHost(t *testing.T) {
	for _, host := range []string{
		"evil.example.com\r\nX-Injected: 1", "evil.example.com\nX: 1",
		"http://evil.example.com", "evil.example.com/a",
		"evil.example.com bad", "evil@example.com", "evil.example.com\t",
	} {
		spec := ReplaySpec{Method: "GET", URL: "http://api.example.com/", Host: host}
		if err := spec.Validate(); err == nil {
			t.Errorf("Validate accepted Host %q", host)
		}
	}
	legal := ReplaySpec{Method: "GET", URL: "http://api.example.com/",
		Host: "api.example.com:8080"}
	if err := legal.Validate(); err != nil {
		t.Errorf("Validate rejected a legal authority: %v", err)
	}
}
