package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// A selected export must be re-importable and contain exactly the requested
// sessions, including tunnels whose bodies the cURL export cannot represent.
func TestExportJSONIDsRoundTripsOnlySelectedSessions(t *testing.T) {
	s := NewStore()
	for i, path := range []string{"/one", "/two", "/three"} {
		s.Add(&Record{Method: "GET", Host: "api.example.com", Path: path,
			Status: "200", RespBody: "body-" + path, RespRaw: []byte("body-" + path)})
		_ = i
	}
	s.Add(&Record{Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true,
		Status: "TUNNEL", RespSize: 2048})
	s.Add(&Record{Method: "GET", Host: "api.example.com", Path: "/pending", Status: "..."})
	all := s.Snapshot()
	if len(all) != 5 {
		t.Fatalf("store has %d sessions", len(all))
	}
	ids := []int{all[1].ID, all[3].ID}
	out := filepath.Join(t.TempDir(), "selected-sessions.json")
	n, err := s.ExportJSONIDs(out, ids)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("exported %d sessions, want 2", n)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var doc []exportedSession
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc) != 2 {
		t.Fatalf("document has %d sessions", len(doc))
	}
	for _, e := range doc {
		if e.ID != ids[0] && e.ID != ids[1] {
			t.Errorf("unselected session #%d leaked into the export", e.ID)
		}
		if e.ID == all[4].ID {
			t.Error("unfinished placeholder was exported")
		}
	}
	back := NewStore()
	// Restore is the ID-preserving import; ImportJSON appends and reassigns
	// IDs, so only Restore can prove the selected #N references survived.
	count, err := back.Restore(out)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 || back.Len() != 2 {
		t.Fatalf("import count=%d store=%d", count, back.Len())
	}
	if _, ok := back.Get(all[3].ID); !ok {
		t.Error("the selected tunnel was lost on round-trip")
	}
	// An empty id set keeps the original ExportJSON behaviour, minus the
	// unfinished placeholder that cannot be imported meaningfully.
	everything := filepath.Join(t.TempDir(), "all.json")
	n, err = s.ExportJSON(everything)
	if err != nil {
		t.Fatal(err)
	}
	if n != 4 {
		t.Errorf("ExportJSON wrote %d sessions, want 4", n)
	}
	if _, err := s.ExportJSONIDs(filepath.Join(t.TempDir(), "none.json"), []int{999}); err != nil {
		t.Fatal(err)
	}
}
