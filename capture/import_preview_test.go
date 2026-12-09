package capture

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func bigBody() []byte { return bytes.Repeat([]byte("H"), MaxBodyBytes*2+137) }

func assertCappedPreview(t *testing.T, r *Record, full []byte, reqTrunc, respTrunc bool) {
	t.Helper()
	want := MaxBodyBytes
	if len(full) < want {
		want = len(full)
	}
	for _, side := range []struct {
		name  string
		raw   []byte
		body  string
		trunc bool
		size  int
	}{
		{"request", r.ReqRaw, r.ReqBody, r.ReqTrunc, r.ReqSize},
		{"response", r.RespRaw, r.RespBody, r.RespTrunc, r.RespSize},
	} {
		wantTrunc := reqTrunc
		if side.name == "response" {
			wantTrunc = respTrunc
		}
		if len(side.raw) != want || !bytes.Equal(side.raw, full[:want]) {
			t.Errorf("%s raw = %d bytes, want the %d-byte prefix", side.name, len(side.raw), want)
		}
		if len(side.body) != want {
			t.Errorf("%s body = %d bytes, want %d", side.name, len(side.body), want)
		}
		if side.trunc != wantTrunc {
			t.Errorf("%s trunc = %v, want %v", side.name, side.trunc, wantTrunc)
		}
		if side.size != len(full) {
			t.Errorf("%s size = %d, want full %d", side.name, side.size, len(full))
		}
	}
}

// HAR files come from other tools with arbitrarily large bodies. Importing
// one must not bypass the in-memory preview cap used by captured sessions.
func TestHARImportCapsBodyPreviews(t *testing.T) {
	body := bigBody()
	var log harLog
	log.Log.Version = "1.2"
	log.Log.Entries = []harEntry{{
		StartedDateTime: "2026-01-01T00:00:00Z", Time: 1,
		Request: harMessage{Method: "POST", URL: "http://x.test/y", HTTPVersion: "HTTP/1.1",
			BodySize: len(body), PostData: &harPostData{MimeType: "text/plain", Text: string(body)}},
		Response: harMessage{Status: 200, StatusText: "OK", HTTPVersion: "HTTP/1.1",
			BodySize: len(body), Content: harContent{Size: len(body), MimeType: "text/plain", Text: string(body)}},
	}}
	data, err := json.Marshal(log)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "large.har")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recs, err := ParseHAR(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("parsed %d records, want 1", len(recs))
	}
	assertCappedPreview(t, recs[0], body, true, true)
}

// Our own export format normally carries capped previews, but a hand-edited
// or older file can hold arbitrary hex. parseImportJSON must enforce the cap.
func TestImportJSONCapsHandEditedPreviews(t *testing.T) {
	body := bigBody()
	text := strings.Repeat("Q", len(body))
	entry := exportedSession{
		ID: 1, Method: "POST", URL: "http://x.test/y", Host: "x.test", Path: "/y",
		Status: "200", StartedAt: "2026-01-01T00:00:00.000Z", Source: "import",
		ReqHex: hex.EncodeToString(body), RespHex: hex.EncodeToString(body),
		ReqBody: text, RespBody: text, ReqSize: len(body), RespSize: len(body),
	}
	data, err := json.Marshal([]exportedSession{entry})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "sessions.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recs, err := parseImportJSON(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 1 {
		t.Fatalf("parsed %d records, want 1", len(recs))
	}
	assertCappedPreview(t, recs[0], body, true, true)
}

// Small imports must stay byte-for-byte intact; the cap is not a blunt trim.
func TestImportJSONKeepsSmallBodiesIntact(t *testing.T) {
	body := []byte("small-body")
	entry := exportedSession{
		ID: 1, Method: "POST", URL: "http://x.test/y", Host: "x.test", Path: "/y",
		Status: "200", StartedAt: "2026-01-01T00:00:00.000Z", Source: "import",
		ReqHex: hex.EncodeToString(body), RespHex: hex.EncodeToString(body),
		ReqBody: string(body), RespBody: string(body), ReqSize: len(body), RespSize: len(body),
	}
	data, _ := json.Marshal([]exportedSession{entry})
	path := filepath.Join(t.TempDir(), "sessions.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	recs, err := parseImportJSON(path)
	if err != nil {
		t.Fatal(err)
	}
	assertCappedPreview(t, recs[0], body, false, false)
}
