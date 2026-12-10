package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPinnedSessionsSurviveClear(t *testing.T) {
	s := NewStore()
	ids := make([]int, 0, 4)
	for i := 0; i < 4; i++ {
		ids = append(ids, s.Add(&Record{Method: "GET", Host: "api.example.com"}))
	}
	if !s.SetPinned(ids[1], true) || !s.SetPinned(ids[3], true) {
		t.Fatal("SetPinned failed on a live session")
	}
	if s.PinnedCount() != 2 {
		t.Fatalf("PinnedCount = %d", s.PinnedCount())
	}
	if n := s.Clear(); n != 2 {
		t.Fatalf("Clear removed %d sessions, want 2", n)
	}
	if s.Len() != 2 || s.PinnedCount() != 2 {
		t.Fatalf("Clear kept %d sessions (%d pinned)", s.Len(), s.PinnedCount())
	}
	for _, r := range s.Snapshot() {
		if !r.Pinned {
			t.Errorf("unpinned #%d survived Clear", r.ID)
		}
	}
	// Explicit deletion always wins over protection.
	if n := s.Delete(ids[3]); n != 1 || s.Len() != 1 {
		t.Errorf("Delete on a pinned session removed %d (remaining %d)", n, s.Len())
	}
	if s.SetPinned(999999, true) {
		t.Error("SetPinned succeeded on a missing ID")
	}
}

func TestPinnedSessionsSurviveEviction(t *testing.T) {
	s := NewStore()
	s.SetMaxSessions(3)
	first := s.Add(&Record{Method: "GET", Host: "first.example.com"})
	s.Add(&Record{Method: "GET", Host: "second.example.com"})
	s.Add(&Record{Method: "GET", Host: "third.example.com"})
	if !s.SetPinned(first, true) {
		t.Fatal("pin failed")
	}
	s.Add(&Record{Method: "GET", Host: "fourth.example.com"})
	snap := s.Snapshot()
	if len(snap) != 3 || snap[0].ID != first || !snap[0].Pinned {
		t.Fatalf("eviction did not skip the pinned row: %+v", snap)
	}
	// The cap yields when more rows are pinned than it allows: protection
	// must never silently discard the operator's pins.
	for _, r := range snap {
		_ = s.SetPinned(r.ID, true)
	}
	s.Add(&Record{Method: "GET", Host: "fifth.example.com"})
	if got := s.Snapshot(); len(got) != 3 || got[0].ID != first {
		t.Fatalf("pinned rows were evicted: %+v", got)
	}
}

func TestPinnedFilterAndFreeText(t *testing.T) {
	records := []Record{
		{ID: 1, Host: "a.example.com", Pinned: true},
		{ID: 2, Host: "b.example.com"},
	}
	for _, q := range []string{"is:pinned", "flag:pinned", "is:star", "置顶"} {
		got := FilterRecords(records, q)
		if len(got) != 1 || got[0].ID != 1 {
			t.Errorf("%q => %+v", q, got)
		}
	}
	if got := FilterRecords(records, ""); len(got) != 2 {
		t.Errorf("empty query = %d", len(got))
	}
}

func TestPinnedSurvivesJSONAndHARRoundTrip(t *testing.T) {
	dir := t.TempDir()
	s := NewStore()
	s.Add(&Record{
		Method: "GET", URL: "http://api.example.com/pin",
		Host: "api.example.com", Path: "/pin", Scheme: "http",
		Status: "200", Note: "keep me", Pinned: true,
	})
	jsonPath := filepath.Join(dir, "sessions.json")
	if n, err := s.ExportJSON(jsonPath); err != nil || n != 1 {
		t.Fatalf("ExportJSON = %d, %v", n, err)
	}
	raw, err := os.ReadFile(jsonPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"pinned": true`) {
		t.Fatalf("export omitted the pin: %s", string(raw))
	}
	back := NewStore()
	if n, err := back.Restore(jsonPath); err != nil || n != 1 {
		t.Fatalf("Restore = %d, %v", n, err)
	}
	if got := back.Snapshot(); len(got) != 1 || !got[0].Pinned {
		t.Errorf("JSON round-trip lost the pin: %+v", got)
	}
	harPath := filepath.Join(dir, "sessions.har")
	if _, err := s.ExportHAR(harPath); err != nil {
		t.Fatal(err)
	}
	raw, err = os.ReadFile(harPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"_pinned": true`) {
		t.Fatalf("HAR omitted the pin: %s", string(raw))
	}
	fromHAR, err := ParseHAR(harPath)
	if err != nil || len(fromHAR) != 1 || !fromHAR[0].Pinned {
		t.Fatalf("HAR round-trip lost the pin: %+v / %v", fromHAR, err)
	}
}
