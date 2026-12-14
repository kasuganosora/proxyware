package capture

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestMockTemplatesAndHitsOnRealTraffic(t *testing.T) {
	p, store := newLoopbackProxy(t)
	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()
	file := filepath.Join(t.TempDir(), "fixture.json")
	if err := os.WriteFile(file, []byte(`{"from":"{{query.page}}"}`), 0644); err != nil {
		t.Fatal(err)
	}
	_, err := p.Mocks.Upsert(MockRule{
		Name: "templated", Enabled: true,
		Match:  RuleMatch{Path: "/api/*"},
		Status: 202, Template: true, FilePath: file,
		ContentType: "application/json",
		Headers:     map[string]string{"X-Mock-Host": "{{host}}", "X-Mock-Req": "{{header.x-test}}"},
	})
	if err != nil {
		t.Fatalf("upsert mock: %v", err)
	}
	req, _ := http.NewRequest("GET", origin.URL+"/api/items?page=7", nil)
	req.Header.Set("X-Test", "sample")
	resp, err := clientThrough(t, p).Do(req)
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 202 || string(body) != `{"from":"7"}` {
		t.Errorf("response = %d %q, want templated fixture", resp.StatusCode, body)
	}
	if resp.Header.Get("Content-Type") != "application/json" ||
		resp.Header.Get("X-Mock-Req") != "sample" ||
		resp.Header.Get("X-Mock-Host") != strings.TrimPrefix(origin.URL, "http://") {
		t.Errorf("mock headers not expanded: %+v", resp.Header)
	}
	if originHits.Load() != 0 || p.Mocks.Hits() != 1 {
		t.Errorf("origin hits=%d mock hits=%d", originHits.Load(), p.Mocks.Hits())
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].MockHit != "templated" {
		t.Errorf("mock provenance missing: %+v", recs)
	}
	// A non-matching path must reach the origin untouched.
	resp2, err := clientThrough(t, p).Get(origin.URL + "/other")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp2.Body)
	_ = resp2.Body.Close()
	if originHits.Load() != 1 {
		t.Errorf("origin hits after non-match = %d, want 1", originHits.Load())
	}
}

func TestMockFromRecordReproducesCapturedResponse(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"ok":true}`)
	}))
	defer origin.Close()
	resp, err := clientThrough(t, p).Get(origin.URL + "/capture/me?x=1")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected one captured session, got %d", len(recs))
	}
	rule := MockFromRecord(&recs[0], "from capture")
	if rule.Match.Path != "/capture/me" || rule.Match.Method != "GET" || rule.Status != 200 {
		t.Errorf("mock match/status = %+v / %d", rule.Match, rule.Status)
	}
	if _, err := p.Mocks.Upsert(rule); err != nil {
		t.Fatalf("upsert generated mock: %v", err)
	}
	resp2, err := clientThrough(t, p).Get(origin.URL + "/capture/me?x=2")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp2.Body)
	_ = resp2.Body.Close()
	if string(body) != `{"ok":true}` || resp2.Header.Get("Content-Type") != "application/json" {
		t.Errorf("generated mock did not reproduce the response: %d %q", resp2.StatusCode, body)
	}
	last := store.Snapshot()
	if got := last[len(last)-1].MockHit; got != "from capture" {
		t.Errorf("generated mock hit = %q", got)
	}
}

func TestMockShortCircuitsConnectTunnel(t *testing.T) {
	p, store := newLoopbackProxy(t)
	if _, err := p.Mocks.Upsert(MockRule{
		Name: "tunnel", Enabled: true, Status: 451, Body: "tunnel mock",
		Match: RuleMatch{Host: "blocked.example.com"},
	}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.Dial("tcp", p.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 451 || string(body) != "tunnel mock" {
		t.Errorf("CONNECT response = %d %q", resp.StatusCode, body)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].MockHit != "tunnel" {
		t.Errorf("tunnel mock provenance missing: %+v", recs)
	}
}

func TestMockRuleValidationAndPersistence(t *testing.T) {
	cases := []struct {
		name string
		rule MockRule
		want string
	}{
		{"no body", MockRule{Name: "x"}, "body"},
		{"bad status", MockRule{Name: "x", Body: "x", Status: 700}, "状态码"},
		{"bad delay", MockRule{Name: "x", Body: "x", DelayMS: 99999}, "延迟"},
		{"bad header", MockRule{Name: "x", Body: "x", Headers: map[string]string{"a:b": "c"}}, "响应头"},
	}
	for _, tc := range cases {
		if err := tc.rule.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want %q", tc.name, err, tc.want)
		}
	}
	path := filepath.Join(t.TempDir(), "nested", "mocks.json")
	s := NewMockSet()
	if err := s.SetPath(path); err != nil {
		t.Fatal(err)
	}
	r, err := s.Upsert(MockRule{Name: "saved", Enabled: true, Body: "ok", Status: 200})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := s.SetEnabled(r.ID, false); !ok || err != nil {
		t.Fatalf("SetEnabled = %v, %v", ok, err)
	}
	reloaded := NewMockSet()
	if err := reloaded.SetPath(path); err != nil {
		t.Fatal(err)
	}
	list := reloaded.List()
	if len(list) != 1 || list[0].Enabled || list[0].ID != r.ID {
		t.Errorf("persisted mock = %+v", list)
	}
	if ok, err := reloaded.Remove(r.ID); !ok || err != nil {
		t.Fatalf("Remove = %v, %v", ok, err)
	}
	if len(reloaded.List()) != 0 {
		t.Error("removed mock still present")
	}
}

func TestMockResponseBodyIsNeverTruncated(t *testing.T) {
	spec := MockResponse{Status: 200, Body: strings.Repeat("z", MaxBodyBytes+100)}
	resp := mockResponse(spec)
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if len(body) != len(spec.Body) || resp.ContentLength != int64(len(body)) ||
		resp.Header.Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Errorf("mock body framing wrong: read=%d declared=%d size=%d",
			len(body), resp.ContentLength, len(spec.Body))
	}
}

// A captured binary response cannot be reproduced as a Go string. The
// generated mock must point at the spooled body instead of silently writing
// replacement characters into the fixture.
func TestMockFromRecordUsesSpooledBodyForBinaryReplies(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "body.bin")
	want := []byte{0x00, 0xff, 0x01, 0xfe}
	if err := os.WriteFile(path, want, 0644); err != nil {
		t.Fatal(err)
	}
	rec := &Record{
		ID: 9, Method: "GET", Host: "api.example.com", Path: "/binary",
		Status: "200", RespRaw: want, BodyPath: path,
		RespHeaders: []Header{{Key: "Content-Type", Value: "application/octet-stream"}},
	}
	rule := MockFromRecord(rec, "binary")
	if rule.FilePath != path || rule.Body != "" {
		t.Fatalf("generated rule = %+v", rule)
	}
	if err := rule.Validate(); err != nil {
		t.Fatal(err)
	}
	resp := mockResponse(rule.spec(httptest.NewRequest("GET", "http://api.example.com/binary", nil)))
	got, err := io.ReadAll(resp.Body)
	if err != nil || len(got) != len(want) || got[0] != 0x00 || got[1] != 0xff {
		t.Errorf("binary fixture = %v (%v)", got, err)
	}
}

// A rule may declare Content-Type through Headers instead of the dedicated
// content_type field. Automatic detection must not overwrite that choice.
func TestMockKeepsHeaderContentTypeWhenSpecOmitsIt(t *testing.T) {
	resp := mockResponse(MockResponse{
		Status: 200, Body: `{"ok":true}`,
		Headers: map[string]string{"Content-Type": "application/json"},
	})
	if got := resp.Header.Get("Content-Type"); got != "application/json" {
		t.Errorf("content-type = %q, want the declared value", got)
	}
}

// The control API can add mocks at runtime. Without a cap a client (or a
// malformed config preset) can grow the ordered list without bound, and every
// request pays a linear scan over it.
func TestMockSetEnforcesRuleLimit(t *testing.T) {
	s := NewMockSet()
	for i := 0; i < maxMocks; i++ {
		if _, err := s.Upsert(MockRule{Name: "m", Enabled: true, Body: "ok"}); err != nil {
			t.Fatalf("upsert %d: %v", i, err)
		}
	}
	if _, err := s.Upsert(MockRule{Name: "overflow", Enabled: true, Body: "ok"}); err == nil {
		t.Error("upsert beyond the cap was accepted")
	}
	tooMany := make([]MockRule, maxMocks+1)
	for i := range tooMany {
		tooMany[i] = MockRule{Name: "m", Enabled: true, Body: "ok"}
	}
	if err := s.Replace(tooMany); err == nil {
		t.Error("replace beyond the cap was accepted")
	}
	if len(s.List()) != maxMocks {
		t.Errorf("list changed after rejected writes: %d", len(s.List()))
	}
}

// An explicit ID from the control plane must not be overwritten by the next
// generated ID; the same collision applies to scripts.
func TestScriptAndMockUpsertDoNotReuseExistingIDs(t *testing.T) {
	m := NewScriptManager()
	first, err := m.Upsert(ScriptRule{ID: "script-1", Name: "first", Enabled: true,
		Source: "function onRequest(ctx){}"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := m.Upsert(ScriptRule{Name: "second", Enabled: true,
		Source: "function onRequest(ctx){}"})
	if err != nil || second.ID == first.ID || len(m.List()) != 2 {
		t.Fatalf("script collision: %+v / %+v / %v", first, second, err)
	}
	s := NewMockSet()
	mockFirst, err := s.Upsert(MockRule{ID: "mock-1", Name: "first", Enabled: true, Body: "a"})
	if err != nil {
		t.Fatal(err)
	}
	mockSecond, err := s.Upsert(MockRule{Name: "second", Enabled: true, Body: "b"})
	if err != nil || mockSecond.ID == mockFirst.ID || len(s.List()) != 2 {
		t.Fatalf("mock collision: %+v / %+v / %v", mockFirst, mockSecond, err)
	}
}

// CONNECT requests reaching the mock engine may be hand-built (TUN, tests,
// control plane), so a nil URL or Header must not panic in mockVars.
func TestMockTunnelRequestSurvivesNilURL(t *testing.T) {
	req := &http.Request{Method: "CONNECT", Host: "api.example.com:443"}
	clone := tunnelScriptRequest(req)
	if clone.URL == nil || clone.Header == nil {
		t.Fatalf("normalised request = %+v", clone)
	}
	s := NewMockSet()
	if _, err := s.Upsert(MockRule{Name: "tunnel", Enabled: true, Status: 200,
		Body: "mocked {{host}}", Template: true, Match: RuleMatch{Path: "api.example.com*"}}); err != nil {
		t.Fatal(err)
	}
	resp, name := s.ApplyTunnel(req)
	if resp == nil || name != "tunnel" {
		t.Fatalf("tunnel mock did not fire: %v / %s", resp, name)
	}
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "mocked api.example.com:443" {
		t.Errorf("body = %q", body)
	}
}

// A missing fixture is already a 502; the rule's own headers must still be
// present so clients can tell which mock answered.
func TestMockMissingFixtureKeepsHeaders(t *testing.T) {
	r := MockRule{Name: "missing", Status: 200, FilePath: filepath.Join(t.TempDir(), "absent.json"),
		Headers: map[string]string{"X-From": "mock"}, ContentType: "application/json"}
	resp := mockResponse(r.spec(httptest.NewRequest("GET", "http://example.com/x", nil)))
	if resp.StatusCode != http.StatusBadGateway || resp.Header.Get("X-From") != "mock" ||
		resp.Header.Get("Content-Type") != "application/json" {
		t.Errorf("missing fixture response = %d / %+v", resp.StatusCode, resp.Header)
	}
}
