package capture

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func gzipBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func deflateBytes(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	if _, err := w.Write([]byte(s)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestDecodeBodyKeepsRawBytes(t *testing.T) {
	doc := `{"user":"示例用户","ok":true}`
	cases := []struct {
		name string
		enc  string
		raw  []byte
	}{
		{"gzip", "gzip", gzipBytes(t, doc)},
		{"deflate", "deflate", deflateBytes(t, doc)},
		{"identity", "identity", []byte(doc)},
		{"none", "", []byte(doc)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			raw := append([]byte(nil), tc.raw...)
			copyBefore := append([]byte(nil), raw...)
			hs := []Header{}
			if tc.enc != "" {
				hs = append(hs, Header{Key: "Content-Encoding", Value: tc.enc})
			}
			text, applied := DecodeBody(raw, hs)
			if text != doc {
				t.Fatalf("decoded %q, want %q (applied=%q)", text, doc, applied)
			}
			if !bytes.Equal(raw, copyBefore) {
				t.Fatal("DecodeBody mutated the raw preview")
			}
		})
	}
}

func TestDisplayBodyPrettyPrintsJSON(t *testing.T) {
	doc := `{"a":1,"b":{"c":2}}`
	r := &Record{
		RespRaw: gzipBytes(t, doc),
		RespHeaders: []Header{
			{Key: "Content-Encoding", Value: "gzip"},
			{Key: "Content-Type", Value: "application/json"},
		},
	}
	text, enc := r.DisplayBody(false)
	if enc != "gzip" {
		t.Fatalf("applied %q", enc)
	}
	if !strings.Contains(text, "\n  \"a\": 1") {
		t.Fatalf("JSON was not indented: %q", text)
	}
	if !bytes.Equal(r.RespRaw, gzipBytes(t, doc)) {
		t.Fatal("DisplayBody changed the captured bytes")
	}
	if label := r.BodyEncodingLabel(false); label != "已解码 gzip" {
		t.Fatalf("encoding label %q", label)
	}
	if !strings.Contains(r.ResponseText(), "\"a\": 1") || !strings.Contains(r.ResponseText(), "已解码 gzip") {
		t.Fatalf("inspector text does not use the decoded view: %q", r.ResponseText())
	}
	if got := PrettyJSON("{broken"); got != "{broken" {
		t.Fatalf("invalid JSON was rewritten: %q", got)
	}
}

func TestStructuredFilter(t *testing.T) {
	records := []Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Path: "/v1", Scheme: "http", Status: "200", Source: "proxy", ReqBody: "", RespBody: "token=alpha"},
		{ID: 2, Method: "POST", Host: "api.example.com", Path: "/v1", Scheme: "http", Status: "404", Source: "proxy", RespBody: "token=beta"},
		{ID: 3, Method: "GET", Host: "cdn.example.com", Path: "/img", Scheme: "https", Status: "503", Source: "replay", RespBody: "oops"},
		{ID: 4, Method: "CONNECT", Host: "secure.example.com:443", Scheme: "https", Tunnel: true, Status: "200", Source: "proxy"},
	}
	cases := []struct {
		query string
		want  []int
	}{
		{"", []int{1, 2, 3, 4}},
		{"host:api", []int{1, 2}},
		{"method:post", []int{2}},
		{"status:4", []int{2}},
		{"status:5xx", []int{3}},
		{"status:200", []int{1, 4}},
		{"body:alpha", []int{1}},
		{"body:beta host:api", []int{2}},
		{"source:replay", []int{3}},
		{"id:3", []int{3}},
		{"scheme:https", []int{3, 4}},
		{"host:api status:404", []int{2}},
		{"host:\"api.example.com\" status:4", []int{2}},
		{"nonexistent", nil},
	}
	for _, tc := range cases {
		got := FilterRecords(records, tc.query)
		ids := make([]int, 0, len(got))
		for i := range got {
			ids = append(ids, got[i].ID)
		}
		if !sameInts(ids, tc.want) {
			t.Errorf("query %q => %v, want %v", tc.query, ids, tc.want)
		}
	}
	if !ParseFilter("host:api").IsStructured() || ParseFilter("plain").IsStructured() {
		t.Error("IsStructured misclassified the query")
	}
	// Unknown keys must stay searchable rather than being silently dropped.
	if ParseFilter("http://x").Text != "http://x" {
		t.Errorf("unknown key lost: %+v", ParseFilter("http://x"))
	}
}

func sameInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestStructuredFilterSearchesDecodedBody(t *testing.T) {
	doc := `{"secret":"needle-in-gzip"}`
	r := Record{
		ID: 9, Method: "GET", Host: "api.example.com", Status: "200",
		RespRaw: gzipBytes(t, doc),
		RespHeaders: []Header{
			{Key: "Content-Encoding", Value: "gzip"},
			{Key: "Content-Type", Value: "application/json"},
		},
	}
	if !r.Matches("body:needle-in-gzip") {
		t.Fatal("body: did not search the decoded gzip payload")
	}
	if r.Matches("body:absent") {
		t.Fatal("body: matched a missing token")
	}
}

func TestStoreMaxSessions(t *testing.T) {
	s := NewStore()
	s.SetMaxSessions(3)
	for i := 0; i < 6; i++ {
		s.Add(&Record{Method: "GET", Host: "example.com", Status: "200"})
	}
	if s.Len() != 3 {
		t.Fatalf("stored %d sessions, want 3", s.Len())
	}
	recs := s.Snapshot()
	if recs[0].ID != 4 || recs[2].ID != 6 {
		t.Fatalf("oldest sessions were not evicted: %v", []int{recs[0].ID, recs[1].ID, recs[2].ID})
	}
	if s.MaxSessions() != 3 {
		t.Fatalf("MaxSessions %d", s.MaxSessions())
	}
	// Lowering the cap immediately trims.
	s.SetMaxSessions(2)
	if s.Len() != 2 {
		t.Fatalf("lowering cap left %d sessions", s.Len())
	}
	s.SetMaxSessions(0)
	for i := 0; i < 4; i++ {
		s.Add(&Record{Method: "GET"})
	}
	if s.Len() != 6 {
		t.Fatalf("unlimited cap lost sessions: %d", s.Len())
	}
}

func TestStoreAutoSaveImportRestore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "autosave.json")
	s := NewStore()
	if err := s.EnableAutoSave(path); err != nil {
		t.Fatal(err)
	}
	if s.AutoSavePath() != path {
		t.Fatal("auto-save path not recorded")
	}
	s.Add(&Record{
		Method: "POST", Host: "example.com", Status: "201", Source: "proxy",
		ReqRaw: []byte{0xDE, 0xAD}, RespRaw: []byte{0xBE, 0xEF},
		ReqBody: "..", RespBody: "..", StartedAt: time.Now().UTC(),
		RespHeaders: []Header{{Key: "Content-Type", Value: "text/plain"}},
	})
	// Auto-save is debounced; flush explicitly to inspect a durable snapshot
	// at a known point rather than racing the 200ms timer.
	if err := s.FlushAutoSave(); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var check []map[string]any
	if err := json.Unmarshal(data, &check); err != nil || len(check) != 1 {
		t.Fatalf("auto-save file invalid: %v len=%d", err, len(check))
	}
	if check[0]["response_hex"] != "beef" {
		t.Fatalf("auto-save lost raw bytes: %v", check[0])
	}

	fresh := NewStore()
	n, err := fresh.ImportJSON(path)
	if err != nil || n != 1 {
		t.Fatalf("ImportJSON n=%d err=%v", n, err)
	}
	got, ok := fresh.Get(1)
	if !ok || !bytes.Equal(got.RespRaw, []byte{0xBE, 0xEF}) {
		t.Fatalf("imported record %+v ok=%v", got, ok)
	}
	if len(got.RespHeaders) != 1 || got.RespHeaders[0].Key != "Content-Type" {
		t.Errorf("response headers were not imported: %v", got.RespHeaders)
	}
	// Restore clears before loading.
	fresh.Add(&Record{Method: "GET"})
	n, err = fresh.Restore(path)
	if err != nil || n != 1 || fresh.Len() != 1 {
		t.Fatalf("Restore n=%d err=%v len=%d", n, err, fresh.Len())
	}
	fresh.DisableAutoSave()
	if fresh.AutoSavePath() != "" {
		t.Fatal("DisableAutoSave did not clear the path")
	}
	if _, err := fresh.ImportJSON(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("ImportJSON accepted a missing file")
	}
	if _, err := fresh.ImportJSON(path); err != nil {
		t.Fatal(err)
	}
	bad := filepath.Join(dir, "bad.json")
	_ = os.WriteFile(bad, []byte(`[{"response_hex":"zz"}]`), 0644)
	if _, err := fresh.ImportJSON(bad); err == nil {
		t.Fatal("ImportJSON accepted invalid hex")
	}
}

func TestExportCurlCommandAndFile(t *testing.T) {
	r := &Record{
		ID: 5, Method: "POST", Host: "api.example.com", Path: "/it'em", Scheme: "https",
		Status: "200",
		ReqHeaders: []Header{
			{Key: "Content-Type", Value: "application/json"},
			{Key: "Host", Value: "api.example.com"},
			{Key: "Content-Length", Value: "9"},
			{Key: "Connection", Value: "keep-alive"},
		},
		ReqRaw: []byte(`{"a":1}`),
	}
	cmd := r.CurlCommand()
	if !strings.Contains(cmd, "-X 'POST'") || !strings.Contains(cmd, "https://api.example.com/it'\\''em") {
		t.Fatalf("bad method/URL quoting: %s", cmd)
	}
	if !strings.Contains(cmd, `-H 'Content-Type: application/json'`) {
		t.Fatalf("header missing: %s", cmd)
	}
	for _, unwanted := range []string{"Host:", "Content-Length", "Connection"} {
		if strings.Contains(cmd, unwanted) {
			t.Errorf("header %q should have been dropped: %s", unwanted, cmd)
		}
	}
	if !strings.Contains(cmd, `--data-raw '{"a":1}'`) {
		t.Fatalf("body missing: %s", cmd)
	}
	r.ReqRaw = []byte{0x00, 0xFF}
	if !strings.Contains(r.CurlCommand(), "二进制请求体") {
		t.Fatal("binary body was inlined into the shell command")
	}

	s := NewStore()
	s.Add(r)
	s.Add(&Record{Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true, Status: "200"})
	path := filepath.Join(t.TempDir(), "replay.sh")
	n, err := s.ExportCurl(path, nil)
	if err != nil || n != 1 {
		t.Fatalf("ExportCurl n=%d err=%v", n, err)
	}
	body, _ := os.ReadFile(path)
	if !strings.Contains(string(body), "# #1 POST api.example.com") {
		t.Fatalf("exported script %q", string(body))
	}
	n, err = s.ExportCurl(path, []int{999})
	if err != nil || n != 0 {
		t.Fatalf("id filter n=%d err=%v", n, err)
	}
}

func TestExportHARAndStats(t *testing.T) {
	s := NewStore()
	s.Add(&Record{
		Method: "GET", Host: "api.example.com", Path: "/a?x=1", Scheme: "http",
		Status: "200", Reason: "OK", Duration: 12 * time.Millisecond,
		ReqSize: 10, RespSize: 200, StartedAt: time.Now().UTC(),
		RespHeaders: []Header{{Key: "Content-Type", Value: "application/json"}},
		RespRaw:     []byte(`{"ok":true}`),
	})
	s.Add(&Record{
		Method: "GET", Host: "api.example.com", Path: "/b", Scheme: "http",
		Status: "503", Reason: "Service Unavailable", Err: "upstream",
		Duration: 8 * time.Millisecond, RespSize: 4,
		RespRaw: []byte{0x00, 0xFF, 0x01, 0x02},
	})
	s.Add(&Record{Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true, Status: "200", Source: "proxy"})
	path := filepath.Join(t.TempDir(), "capture.har")
	n, err := s.ExportHAR(path)
	if err != nil || n != 3 {
		t.Fatalf("ExportHAR n=%d err=%v", n, err)
	}
	var har map[string]any
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &har); err != nil {
		t.Fatalf("HAR is not JSON: %v", err)
	}
	log := har["log"].(map[string]any)
	if log["version"] != "1.2" {
		t.Fatalf("HAR version %v", log["version"])
	}
	entries := log["entries"].([]any)
	if len(entries) != 3 {
		t.Fatalf("HAR entries %d", len(entries))
	}
	first := entries[0].(map[string]any)
	req := first["request"].(map[string]any)
	if req["url"] != "http://api.example.com/a?x=1" {
		t.Fatalf("HAR URL %v", req["url"])
	}
	if len(req["queryString"].([]any)) != 1 {
		t.Fatal("HAR query string was not parsed")
	}
	resp := first["response"].(map[string]any)
	if resp["status"].(float64) != 200 {
		t.Fatalf("HAR status %v", resp["status"])
	}
	second := entries[1].(map[string]any)["response"].(map[string]any)
	content := second["content"].(map[string]any)
	if content["encoding"] != "base64" {
		t.Fatalf("binary response should be base64 encoded: %v", content)
	}

	st := s.Stats()
	if st.Total != 3 || st.Errors != 1 || st.Tunnels != 1 {
		t.Fatalf("stats %+v", st)
	}
	if st.BytesIn != 204 || st.BytesOut != 10 {
		t.Fatalf("byte counters %d/%d", st.BytesIn, st.BytesOut)
	}
	if st.ByStatus["2xx"] != 1 || st.ByStatus["5xx"] != 1 || st.ByStatus["TUNNEL"] != 1 {
		t.Fatalf("status buckets %v", st.ByStatus)
	}
	if st.ByHost["api.example.com"] != 2 {
		t.Fatalf("host buckets %v", st.ByHost)
	}
	if st.AvgDuration != 10*time.Millisecond {
		t.Fatalf("avg duration %v", st.AvgDuration)
	}
}
