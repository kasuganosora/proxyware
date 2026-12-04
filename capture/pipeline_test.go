package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Every test below drives a real request through a real loopback proxy. A
// rule or breakpoint that is merely "wired" but never consulted would leave
// the origin counter at zero and the assertions below would fail.

func TestBlockRuleShortCircuitsUpstream(t *testing.T) {
	p, store := newLoopbackProxy(t)
	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()

	if _, err := p.Rules.Upsert(Rule{
		Name: "屏蔽示例", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 451,
		Body: "blocked by rule",
	}); err != nil {
		t.Fatalf("upsert block rule: %v", err)
	}

	resp, err := clientThrough(t, p).Get(origin.URL + "/blocked")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 451 {
		t.Errorf("status = %d, want 451", resp.StatusCode)
	}
	if string(body) != "blocked by rule" {
		t.Errorf("body = %q, want rule body", body)
	}
	if n := originHits.Load(); n != 0 {
		t.Errorf("origin was hit %d times, block rule should short-circuit", n)
	}
	if h := resp.Header.Get("X-Proxyware-Rule"); h != "屏蔽示例" {
		t.Errorf("rule header = %q", h)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || len(recs[0].RuleHits) != 1 || recs[0].RuleHits[0] != "屏蔽示例" {
		t.Errorf("rule hits not recorded: %+v", recs)
	}
}

func TestRewriteRuleModifiesWhatOriginSees(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	var gotHeader, gotPath string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get("X-Injected")
		gotPath = r.URL.RequestURI()
		fmt.Fprint(w, "ok")
	}))
	defer origin.Close()

	if _, err := p.Rules.Upsert(Rule{
		Name: "改写", Enabled: true, Kind: RuleRewrite,
		Match:       RuleMatch{Path: "/old"},
		SetHeaders:  map[string]string{"X-Injected": "yes"},
		DelHeaders:  []string{"X-Proxyware-Selftest"},
		PathRewrite: "/new?a=1",
	}); err != nil {
		t.Fatalf("upsert rewrite rule: %v", err)
	}

	req, _ := http.NewRequest("GET", origin.URL+"/old", nil)
	req.Header.Set("X-Proxyware-Selftest", "remove-me")
	resp, err := clientThrough(t, p).Do(req)
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if gotHeader != "yes" {
		t.Errorf("origin saw X-Injected=%q, want yes", gotHeader)
	}
	if gotPath != "/new?a=1" {
		t.Errorf("origin saw path %q, want /new?a=1", gotPath)
	}
}

func TestMapRemoteRuleRedirectsHost(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "first")
	}))
	defer first.Close()
	second := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "second")
	}))
	defer second.Close()

	target := strings.TrimPrefix(second.URL, "http://")
	if _, err := p.Rules.Upsert(Rule{
		Name: "映射", Enabled: true, Kind: RuleMapRemote,
		Match: RuleMatch{Path: "/mapped"}, TargetHost: target, TargetScheme: "http",
	}); err != nil {
		t.Fatalf("upsert map-remote rule: %v", err)
	}
	resp, err := clientThrough(t, p).Get(first.URL + "/mapped")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "second" {
		t.Errorf("body = %q, want response from the mapped origin", body)
	}
}

func TestMapLocalRuleServesFile(t *testing.T) {
	p, store := newLoopbackProxy(t)
	dir := t.TempDir()
	file := filepath.Join(dir, "fixture.json")
	if err := os.WriteFile(file, []byte(`{"local":true}`), 0644); err != nil {
		t.Fatal(err)
	}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "should not be reached")
	}))
	defer origin.Close()

	if _, err := p.Rules.Upsert(Rule{
		Name: "本地映射", Enabled: true, Kind: RuleMapLocal,
		Match: RuleMatch{Path: "/local"}, FilePath: file,
		ContentType: "application/json",
	}); err != nil {
		t.Fatalf("upsert map-local rule: %v", err)
	}
	resp, err := clientThrough(t, p).Get(origin.URL + "/local")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != `{"local":true}` {
		t.Errorf("body = %q, want local file bytes", body)
	}
	if ct := resp.Header.Get("Content-Type"); ct != "application/json" {
		t.Errorf("content type = %q", ct)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Status != "200" {
		t.Errorf("local response was not recorded as 200: %+v", recs)
	}
}

func TestRuleSetPersistenceAndValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rules.json")
	rs := NewRuleSet()
	if err := rs.SetPath(path); err != nil {
		t.Fatalf("SetPath on missing file should be fine: %v", err)
	}
	r, err := rs.Upsert(Rule{Name: "r1", Enabled: true, Kind: RuleBlock, Status: 403})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if _, err := rs.Upsert(Rule{Name: "bad", Enabled: true, Kind: RuleKind("nope")}); err == nil {
		t.Error("unknown rule kind should be rejected")
	}
	if _, err := rs.Upsert(Rule{Name: "bad", Enabled: true, Kind: RuleBlock, Status: 999}); err == nil {
		t.Error("invalid status should be rejected")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("rules file was not written: %v", err)
	}
	var onDisk []Rule
	if err := json.Unmarshal(data, &onDisk); err != nil || len(onDisk) != 1 {
		t.Fatalf("bad rules file: %v %+v", err, onDisk)
	}
	fresh := NewRuleSet()
	if err := fresh.SetPath(path); err != nil {
		t.Fatalf("reload: %v", err)
	}
	if got := fresh.List(); len(got) != 1 || got[0].ID != r.ID {
		t.Errorf("reloaded rules = %+v", got)
	}
	if ok, err := fresh.SetEnabled(r.ID, false); !ok || err != nil {
		t.Errorf("SetEnabled: %v %v", ok, err)
	}
	resp, _ := fresh.Apply(mustRequest(t, "http://example.com/x"))
	if resp != nil {
		t.Error("disabled rule still fired")
	}
	if ok, err := fresh.Remove(r.ID); !ok || err != nil {
		t.Errorf("Remove: %v %v", ok, err)
	}
	if len(fresh.List()) != 0 {
		t.Error("rule was not removed")
	}
}

func mustRequest(t *testing.T, raw string) *http.Request {
	t.Helper()
	req, err := http.NewRequest("GET", raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	return req
}

func TestRequestBreakpointPausesAndAppliesEdit(t *testing.T) {
	p, store := newLoopbackProxy(t)
	p.Breakpoints.SetTimeout(3 * time.Second)
	var gotMethod, gotBody, gotHeader string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		gotMethod, gotBody = r.Method, string(body)
		gotHeader = r.Header.Get("X-Edited")
		fmt.Fprint(w, "done")
	}))
	defer origin.Close()

	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "暂停", Enabled: true, Phase: BreakRequest, Path: "/paused",
	}); err != nil {
		t.Fatalf("upsert breakpoint: %v", err)
	}

	type outcome struct {
		resp *http.Response
		err  error
	}
	client := clientThrough(t, p)
	done := make(chan outcome, 1)
	go func() {
		req, _ := http.NewRequest("POST", origin.URL+"/paused", strings.NewReader("original"))
		resp, err := client.Do(req)
		done <- outcome{resp, err}
	}()

	pending := waitForPending(t, p.Breakpoints, 1)
	info := pending[0]
	if info.Phase != "request" || !strings.Contains(info.Body, "original") {
		t.Fatalf("unexpected pending snapshot: %+v", info)
	}
	if !p.Breakpoints.Resolve(info.ID, BreakContinue, BreakEdit{
		Method: "PUT", Headers: []Header{{Key: "X-Edited", Value: "1"}},
		Body: []byte("replaced"), BodyEdited: true,
	}) {
		t.Fatal("Resolve returned false")
	}
	select {
	case out := <-done:
		if out.err != nil {
			t.Fatalf("paused request failed: %v", out.err)
		}
		_, _ = io.Copy(io.Discard, out.resp.Body)
		_ = out.resp.Body.Close()
	case <-time.After(4 * time.Second):
		t.Fatal("request never resumed")
	}
	if gotMethod != "PUT" || gotBody != "replaced" || gotHeader != "1" {
		t.Errorf("origin saw method=%q body=%q header=%q; edits were not applied",
			gotMethod, gotBody, gotHeader)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Breakpoint != "暂停" {
		t.Errorf("breakpoint name not recorded: %+v", recs)
	}
}

func TestBreakpointDropAndTimeout(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()

	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "丢弃", Enabled: true, Phase: BreakRequest, Path: "/drop",
	}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	done := make(chan int, 1)
	go func() {
		resp, err := client.Get(origin.URL + "/drop")
		if err != nil {
			done <- -1
			return
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()
	pending := waitForPending(t, p.Breakpoints, 1)
	if !p.Breakpoints.Resolve(pending[0].ID, BreakDrop, BreakEdit{}) {
		t.Fatal("Resolve(drop) returned false")
	}
	select {
	case code := <-done:
		if code != http.StatusForbidden {
			t.Errorf("dropped request status = %d, want 403", code)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("dropped request never returned")
	}

	// A paused exchange nobody resolves must continue on timeout, otherwise
	// the proxy would wedge a whole client connection.
	p.Breakpoints.SetTimeout(150 * time.Millisecond)
	start := time.Now()
	resp, err := clientThrough(t, p).Get(origin.URL + "/drop")
	if err != nil {
		t.Fatalf("timed-out breakpoint should continue: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if elapsed := time.Since(start); elapsed > 3*time.Second {
		t.Errorf("timeout path took %v", elapsed)
	}
	if n := p.Breakpoints.PendingCount(); n != 0 {
		t.Errorf("%d paused exchanges leaked after timeout", n)
	}
}

func TestResponseBreakpointEditsStatusAndBody(t *testing.T) {
	p, store := newLoopbackProxy(t)
	p.Breakpoints.SetTimeout(3 * time.Second)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		fmt.Fprint(w, "from origin")
	}))
	defer origin.Close()
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "响应断点", Enabled: true, Phase: BreakResponse, Path: "/resp",
	}); err != nil {
		t.Fatal(err)
	}

	client := clientThrough(t, p)
	done := make(chan *http.Response, 1)
	go func() {
		resp, err := client.Get(origin.URL + "/resp")
		if err != nil {
			t.Errorf("request failed: %v", err)
			return
		}
		done <- resp
	}()
	pending := waitForPending(t, p.Breakpoints, 1)
	if pending[0].Phase != "response" || pending[0].Status != 200 {
		t.Fatalf("unexpected pending response: %+v", pending[0])
	}
	p.Breakpoints.Resolve(pending[0].ID, BreakContinue, BreakEdit{
		Status: 418, Body: []byte("edited teapot"), BodyEdited: true,
	})
	select {
	case resp := <-done:
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != 418 || string(body) != "edited teapot" {
			t.Errorf("client saw %d %q", resp.StatusCode, body)
		}
	case <-time.After(4 * time.Second):
		t.Fatal("response never resumed")
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Status != "418" {
		t.Errorf("edited response not recorded: %+v", recs)
	}
}

func TestRecordExtensionsSurviveExportImport(t *testing.T) {
	dir := t.TempDir()
	store := NewStore()
	rec := &Record{
		Method: "GET", Host: "example.com", Path: "/", Scheme: "https",
		Status: "200", Proto: "HTTP/2.0", MITM: true, ClientAddr: "127.0.0.1:1",
		RuleHits: []string{"r1", "r2"}, Breakpoint: "bp", Note: "备注",
		Tags: []string{"a", "b"}, BodyPath: "/tmp/body",
		Frames: []Frame{{Seq: 1, Direction: "client", Opcode: 1, Length: 3, Payload: "abc", At: time.Now()}},
		ReqRaw: []byte("req"), RespRaw: []byte("resp"),
	}
	store.Add(rec)
	path := filepath.Join(dir, "sessions.json")
	if _, err := store.ExportJSON(path); err != nil {
		t.Fatal(err)
	}
	// A snapshot must not share the slice fields with the store: mutating the
	// snapshot must not change what a later snapshot sees.
	snap := store.Snapshot()
	snap[0].RuleHits[0] = "mutated"
	snap[0].Tags[0] = "mutated"
	if got := store.Snapshot()[0].RuleHits[0]; got != "r1" {
		t.Errorf("RuleHits leaked shared backing array: %q", got)
	}
	fresh := NewStore()
	if _, err := fresh.ImportJSON(path); err != nil {
		t.Fatal(err)
	}
	got := fresh.Snapshot()[0]
	if got.Proto != "HTTP/2.0" || !got.MITM || got.ClientAddr != "127.0.0.1:1" ||
		got.Breakpoint != "bp" || got.Note != "备注" || got.BodyPath != "/tmp/body" {
		t.Errorf("scalar extensions lost on import: %+v", got)
	}
	if len(got.RuleHits) != 2 || len(got.Tags) != 2 || len(got.Frames) != 1 {
		t.Errorf("slice extensions lost on import: %+v", got)
	}
}

func waitForPending(t *testing.T, m *BreakpointManager, want int) []PendingBreak {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if got := m.PendingList(); len(got) >= want {
			return got
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("breakpoint never paused an exchange (pending=%d)", m.PendingCount())
	return nil
}
