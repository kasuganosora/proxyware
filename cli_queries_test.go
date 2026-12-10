package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxyware/capture"
)

// The headless query flags wire the kernel APIs that previously had only test
// consumers: FilterRecords, Record.Matches, DiffText, DeleteMatching and
// FlushAutoSave. One end-to-end -check run must exercise all of them.
func TestRunCheckQueryFlagsReachKernel(t *testing.T) {
	dir := t.TempDir()
	store := capture.NewStore()
	if err := store.EnableAutoSave(filepath.Join(dir, "auto.json")); err != nil {
		t.Fatal(err)
	}
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	before := store.AutoSaveWrites()
	code := runCheck(store, proxy, replayOptions{
		Filter: "method:GET", Diff: "1,2",
		DeleteMatching: "method:POST", FlushAutoSave: true,
	})
	if code != 0 {
		t.Fatalf("runCheck returned %d", code)
	}
	for _, r := range store.Snapshot() {
		if strings.EqualFold(r.Method, "POST") {
			t.Fatalf("DeleteMatching left a POST session: #%d", r.ID)
		}
	}
	if store.AutoSaveWrites() <= before {
		t.Fatal("FlushAutoSave did not write a snapshot")
	}
	if _, err := os.Stat(filepath.Join(dir, "auto.json")); err != nil {
		t.Fatalf("auto-save snapshot missing: %v", err)
	}
}

func TestPrintSessionDiffRejectsBadSpecs(t *testing.T) {
	store := capture.NewStore()
	store.Add(&capture.Record{Method: "GET", Host: "a.example.com", Status: "200"})
	for _, spec := range []string{"1", "1,2,3", "x,2", "1,999"} {
		if code := printSessionDiff(store, spec); code == 0 {
			t.Errorf("printSessionDiff(%q) accepted an invalid spec", spec)
		}
	}
	store.Add(&capture.Record{Method: "GET", Host: "b.example.com", Status: "500"})
	if code := printSessionDiff(store, "1,2"); code != 0 {
		t.Fatalf("valid diff spec returned %d", code)
	}
}

// The CLI's -filter / -delete-matching share ParseFilter with the GUI search
// box; the new metadata keys must work headlessly as well.
func TestCLIFilterUsesMetadataKeys(t *testing.T) {
	records := []capture.Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Status: "200", Proto: "HTTP/1.1",
			RespHeaders: []capture.Header{{Key: "Content-Type", Value: "application/json"}},
			Tags:        []string{"重点"}, Note: "排查"},
		{ID: 2, Method: "GET", Host: "api.example.com", Status: "500", Proto: "HTTP/2.0",
			MITM: true, Source: "replay", ReplayOf: 1},
	}
	for _, q := range []string{"type:json", "tag:重点", "note:排查", "protocol:h2",
		"flag:mitm", "flag:replay", "flag:error", "proto:http"} {
		if code := printFilteredSessions(records, q); code != 0 {
			t.Errorf("CLI filter %q returned %d", q, code)
		}
	}
	store := capture.NewStore()
	for i := range records {
		r := records[i]
		store.Add(&r)
	}
	if n := store.DeleteMatching(capture.ParseFilter("tag:重点")); n != 1 || store.Len() != 1 {
		t.Errorf("-delete-matching with a tag removed %d (remaining %d)", n, store.Len())
	}
}
