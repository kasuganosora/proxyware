package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// A session can have a truncated request preview and a complete response
// preview (or vice versa). The legacy combined flag collapsed both into one
// bool, so a round-trip mislabelled the untouched side.
func TestExportRoundTripKeepsPerSideTruncFlags(t *testing.T) {
	for _, tc := range []struct {
		name      string
		req, resp bool
	}{
		{"request only", true, false},
		{"response only", false, true},
		{"both", true, true},
		{"neither", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "sessions.json")
			s := NewStore()
			s.Add(&Record{
				Method: "POST", URL: "http://x.test/y", Host: "x.test", Path: "/y",
				Status: "200", StartedAt: time.Now(), Source: "proxy",
				ReqRaw: []byte("req"), RespRaw: []byte("resp"),
				ReqBody: "req", RespBody: "resp", ReqSize: 3, RespSize: 4,
				ReqTrunc: tc.req, RespTrunc: tc.resp,
			})
			if n, err := s.ExportJSON(path); n != 1 || err != nil {
				t.Fatalf("ExportJSON n=%d err=%v", n, err)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var raw []map[string]any
			if err := json.Unmarshal(data, &raw); err != nil {
				t.Fatal(err)
			}
			if len(raw) != 1 {
				t.Fatalf("exported %d entries", len(raw))
			}
			if got, ok := raw[0]["request_body_preview_truncated"].(bool); !ok || got != tc.req {
				t.Errorf("request flag = %v (present=%v), want %v", got, ok, tc.req)
			}
			if got, ok := raw[0]["response_body_preview_truncated"].(bool); !ok || got != tc.resp {
				t.Errorf("response flag = %v (present=%v), want %v", got, ok, tc.resp)
			}
			recs, err := parseImportJSON(path)
			if err != nil {
				t.Fatal(err)
			}
			if len(recs) != 1 {
				t.Fatalf("imported %d records", len(recs))
			}
			if recs[0].ReqTrunc != tc.req || recs[0].RespTrunc != tc.resp {
				t.Errorf("round trip: req=%v resp=%v, want %v / %v",
					recs[0].ReqTrunc, recs[0].RespTrunc, tc.req, tc.resp)
			}
		})
	}
}

// Older files only carry the combined flag; importing them must still work
// and keep the historical behaviour.
func TestImportLegacyCombinedTruncFlag(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sessions.json")
	entry := exportedSession{
		ID: 1, Method: "GET", URL: "http://x.test/y", Host: "x.test", Path: "/y",
		Status: "200", StartedAt: "2026-01-01T00:00:00.000Z", Source: "import",
		ReqBody: "req", RespBody: "resp", BodyTruncated: true,
	}
	data, _ := json.Marshal([]exportedSession{entry})
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recs, err := parseImportJSON(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 || !recs[0].ReqTrunc || !recs[0].RespTrunc {
		t.Errorf("legacy import = %+v, want both sides truncated", recs)
	}
}
