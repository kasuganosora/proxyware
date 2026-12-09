package capture

import (
	"bytes"
	"encoding/csv"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAutoSaveDebounceCoalescesWrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "debounced.json")
	s := NewStore()
	if err := s.EnableAutoSave(path); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 20; i++ {
		s.Add(&Record{Method: "GET", Status: "200", RespBody: "done", Source: "proxy"})
	}
	// Without debounce this would be 21 synchronous writes.
	time.Sleep(autoSaveDebounce + 150*time.Millisecond)
	if writes := s.AutoSaveWrites(); writes > 3 {
		t.Errorf("20 rapid changes caused %d disk writes, want <= 3", writes)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(data), `"status": "200"`); count != 20 {
		t.Errorf("final snapshot has %d completed sessions, want 20", count)
	}
	if err := s.FlushAutoSave(); err != nil {
		t.Fatal(err)
	}
	s.DisableAutoSave()
}

func TestStoreDeleteAnnotateAndDeleteMatching(t *testing.T) {
	s := NewStore()
	for i, status := range []string{"200", "404", "500", "200"} {
		s.Add(&Record{Method: "GET", Host: "example.com", Status: status,
			Path: "/" + string(rune('a'+i)), Source: "proxy"})
	}
	if n := s.Delete(2, 99); n != 1 {
		t.Errorf("Delete removed %d, want 1", n)
	}
	if !s.Annotate(1, "需要复查", []string{"重点", "api"}) {
		t.Error("Annotate returned false")
	}
	if !s.AddTag(1, "重点") {
		t.Error("AddTag returned false")
	}
	got, ok := s.Get(1)
	if !ok || got.Note != "需要复查" || len(got.Tags) != 2 {
		t.Errorf("annotation lost or duplicated: %+v ok=%v", got, ok)
	}
	if n := s.DeleteMatching(ParseFilter("status:5")); n != 1 || s.Len() != 2 {
		t.Errorf("DeleteMatching n=%d remaining=%d", n, s.Len())
	}
	s.Clear()
	if s.Len() != 0 {
		t.Error("Clear did not empty the store")
	}
}

func TestHARRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "sessions.har")
	src := NewStore()
	src.Add(&Record{
		Method: "POST", URL: "http://example.com/api?q=1", Host: "example.com",
		Path: "/api?q=1", Scheme: "http", Status: "201", Reason: "Created",
		Proto: "HTTP/1.1", Duration: 12 * time.Millisecond,
		ReqHeaders:  []Header{{Key: "Content-Type", Value: "application/json"}},
		RespHeaders: []Header{{Key: "Content-Type", Value: "application/json"}},
		ReqRaw:      []byte(`{"a":1}`), RespRaw: []byte(`{"ok":true}`),
		ReqBody: `{"a":1}`, RespBody: `{"ok":true}`, Source: "proxy",
	})
	if n, err := src.ExportHAR(path); n != 1 || err != nil {
		t.Fatalf("ExportHAR n=%d err=%v", n, err)
	}
	fresh := NewStore()
	if n, err := fresh.ImportHAR(path); n != 1 || err != nil {
		t.Fatalf("ImportHAR n=%d err=%v", n, err)
	}
	got := fresh.Snapshot()[0]
	if got.Method != "POST" || got.Status != "201" || got.Path != "/api?q=1" {
		t.Errorf("HAR request line lost: %+v", got)
	}
	if string(got.ReqRaw) != `{"a":1}` || string(got.RespRaw) != `{"ok":true}` {
		t.Errorf("HAR bodies lost: %q / %q", got.ReqRaw, got.RespRaw)
	}
	if got.Source != "har-import" || got.Proto != "HTTP/1.1" {
		t.Errorf("HAR provenance lost: %+v", got)
	}
	// A corrupt HAR must not replace a live session list.
	bad := filepath.Join(dir, "bad.har")
	if err := os.WriteFile(bad, []byte(`{"log":{"entries":[`), 0644); err != nil {
		t.Fatal(err)
	}
	if n, err := fresh.RestoreHAR(bad); err == nil || n != 0 {
		t.Errorf("RestoreHAR accepted a corrupt file: n=%d err=%v", n, err)
	}
	if fresh.Len() != 1 {
		t.Errorf("corrupt RestoreHAR wiped the store: len=%d", fresh.Len())
	}
}

func TestCookieParsing(t *testing.T) {
	r := &Record{
		ReqHeaders: []Header{{Key: "Cookie", Value: "sid=abc; theme=dark; flag="}},
		RespHeaders: []Header{
			{Key: "Set-Cookie", Value: "token=xyz; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=3600"},
			{Key: "Set-Cookie", Value: "lang=zh; Domain=example.com"},
		},
	}
	req := r.RequestCookies()
	if len(req) != 3 || req[0].Name != "sid" || req[0].Value != "abc" || req[1].Value != "dark" {
		t.Errorf("request cookies = %+v", req)
	}
	resp := r.ResponseCookies()
	if len(resp) != 2 {
		t.Fatalf("response cookies = %+v", resp)
	}
	if !resp[0].HttpOnly || !resp[0].Secure || resp[0].SameSite != "Lax" ||
		resp[0].MaxAge != "3600" || resp[0].Path != "/" || resp[0].Value != "xyz" {
		t.Errorf("Set-Cookie attributes lost: %+v", resp[0])
	}
	if resp[1].Domain != "example.com" {
		t.Errorf("second cookie attributes lost: %+v", resp[1])
	}
}

func TestReportsAndDiff(t *testing.T) {
	dir := t.TempDir()
	s := NewStore()
	s.Add(&Record{Method: "GET", Host: "example.com", Path: "/a", Status: "200",
		Proto: "HTTP/1.1", Source: "proxy", ReqRaw: []byte("a"), RespRaw: []byte("one")})
	s.Add(&Record{Method: "GET", Host: "example.com", Path: "/a", Status: "500",
		Proto: "HTTP/2.0", Source: "replay", ReplayOf: 1,
		ReqRaw: []byte("a"), RespRaw: []byte("two"),
		RespHeaders: []Header{{Key: "X-Flag", Value: "yes"}}})

	csvPath := filepath.Join(dir, "sessions.csv")
	if n, err := s.ExportCSV(csvPath); n != 2 || err != nil {
		t.Fatalf("ExportCSV n=%d err=%v", n, err)
	}
	f, err := os.Open(csvPath)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(f).ReadAll()
	_ = f.Close()
	if err != nil || len(rows) != 3 || rows[2][4] != "500" {
		t.Fatalf("CSV content = %+v err=%v", rows, err)
	}
	mdPath := filepath.Join(dir, "report.md")
	if n, err := s.ExportMarkdown(mdPath); n != 2 || err != nil {
		t.Fatalf("ExportMarkdown n=%d err=%v", n, err)
	}
	md, _ := os.ReadFile(mdPath)
	if !strings.Contains(string(md), "抓包会话报告") || !strings.Contains(string(md), "HTTP/2.0") {
		t.Errorf("markdown report missing content: %s", md)
	}

	recs := s.Snapshot()
	diffs := DiffRecords(recs[0], recs[1])
	var fields []string
	for _, d := range diffs {
		fields = append(fields, d.Field)
	}
	joined := strings.Join(fields, "|")
	for _, want := range []string{"状态", "协议", "响应体", "响应头 x-flag"} {
		if !strings.Contains(joined, want) {
			t.Errorf("diff missing %q: %v", want, fields)
		}
	}
	if text := DiffText(recs[0], recs[0]); !strings.Contains(text, "没有差异") {
		t.Errorf("identical records should have no diff: %s", text)
	}
	if !strings.Contains(DiffText(recs[0], recs[1]), "处差异") {
		t.Error("DiffText did not summarise the differences")
	}
}

func TestSpoolCapturesFullBodyForTruncatedResponse(t *testing.T) {
	p, store := newLoopbackProxy(t)
	dir := t.TempDir()
	if err := p.SetSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	payload := bytes.Repeat([]byte("z"), MaxBodyBytes*2+77)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer origin.Close()
	resp, err := clientThrough(t, p).Get(origin.URL + "/big")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !bytes.Equal(body, payload) {
		t.Fatal("spooling changed the forwarded bytes")
	}
	r := store.Snapshot()[0]
	if !r.RespTrunc || r.BodyPath == "" {
		t.Fatalf("truncated response was not spooled: %+v", r)
	}
	spooled, err := store.SpooledBody(&r)
	if err != nil || !bytes.Equal(spooled, payload) {
		t.Errorf("spool file does not contain the full body: err=%v len=%d want=%d",
			err, len(spooled), len(payload))
	}
	if r.RespSize != len(payload) {
		t.Errorf("RespSize=%d want=%d", r.RespSize, len(payload))
	}
}
