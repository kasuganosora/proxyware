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

// The scripting tests drive real requests through the loopback proxy. A
// hook that is merely "wired" but never executed leaves the origin counter
// and the script log empty, so the assertions below cannot pass on a stub.

func TestScriptHooksRewriteBothHalvesOfARealExchange(t *testing.T) {
	p, store := newLoopbackProxy(t)
	var originHits atomic.Int64
	var gotPath, gotHeader string
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		gotPath, gotHeader = r.URL.RequestURI(), r.Header.Get("X-Script")
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()

	_, err := p.Scripts.Upsert(ScriptRule{
		Name: "rewrite", Enabled: true,
		Match: RuleMatch{Path: "/scripted"},
		Source: `function onRequest(ctx) {
			ctx.setHeader('X-Script', 'yes');
			ctx.setPath('/rewritten?q=1');
			console.log('req ' + ctx.path);
		}
		function onResponse(ctx) {
			ctx.setRespHeader('X-Scripted', '1');
			ctx.setStatus(201);
			ctx.setResponseBody('scripted');
		}`,
	})
	if err != nil {
		t.Fatalf("upsert script: %v", err)
	}
	resp, err := clientThrough(t, p).Get(origin.URL + "/scripted")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 201 || string(body) != "scripted" {
		t.Errorf("response = %d %q, want 201 scripted", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Scripted") != "1" {
		t.Error("onResponse header edit was not applied")
	}
	if gotPath != "/rewritten?q=1" || gotHeader != "yes" || originHits.Load() != 1 {
		t.Errorf("origin saw path=%q header=%q hits=%d", gotPath, gotHeader, originHits.Load())
	}
	recs := store.Snapshot()
	if len(recs) != 1 || len(recs[0].ScriptHits) != 2 {
		t.Fatalf("script hits not recorded: %+v", recs)
	}
	for _, hit := range recs[0].ScriptHits {
		if hit != "rewrite" {
			t.Errorf("unexpected script hit %q", hit)
		}
	}
	st := p.Scripts.Stats()
	if st.Runs != 2 || st.Errors != 0 {
		t.Errorf("script stats = %+v, want 2 runs / 0 errors", st)
	}
	logs := p.Scripts.Logs()
	found := false
	for _, l := range logs {
		if l.Level == "info" && strings.Contains(l.Message, "req /scripted") {
			found = true
		}
	}
	if !found {
		t.Errorf("console.log missing from script logs: %+v", logs)
	}
}

func TestScriptMockShortCircuitsUpstream(t *testing.T) {
	p, store := newLoopbackProxy(t)
	var originHits atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		originHits.Add(1)
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()

	_, err := p.Scripts.Upsert(ScriptRule{
		Name: "mock-api", Enabled: true,
		Match: RuleMatch{Path: "/mocked"},
		Source: `function onRequest(ctx) {
			ctx.mock({status: 203, headers: {'X-Mock': 'script'}, body: {ok: true}});
		}`,
	})
	if err != nil {
		t.Fatalf("upsert script: %v", err)
	}
	resp, err := clientThrough(t, p).Get(origin.URL + "/mocked")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 203 || string(body) != `{"ok":true}` {
		t.Errorf("response = %d %q, want 203 JSON object", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Proxyware-Script") != "mock-api" || resp.Header.Get("X-Mock") != "script" {
		t.Error("mock provenance headers missing")
	}
	if originHits.Load() != 0 {
		t.Errorf("origin was hit %d times; mock must short-circuit", originHits.Load())
	}
	recs := store.Snapshot()
	if len(recs) != 1 || len(recs[0].ScriptHits) != 1 {
		t.Errorf("mock script hit not recorded: %+v", recs)
	}
	if p.Scripts.Stats().Mocks != 1 {
		t.Errorf("mock counter = %d, want 1", p.Scripts.Stats().Mocks)
	}
}

func TestScriptValidationRejectsBadSources(t *testing.T) {
	cases := []struct {
		name string
		rule ScriptRule
		want string
	}{
		{"syntax", ScriptRule{Source: "function onRequest(ctx) {"}, "语法错误"},
		{"no hook", ScriptRule{Source: "var a = 1;"}, "onRequest"},
		{"timeout", ScriptRule{Source: "function onRequest(ctx){}", TimeoutMS: 99999}, "超时"},
		{"empty", ScriptRule{}, "为空"},
		{"bad match", ScriptRule{Source: "function onRequest(ctx){}", Match: RuleMatch{Regex: true, Host: "["}}, "正则"},
	}
	for _, tc := range cases {
		err := tc.rule.Validate()
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: Validate() = %v, want error containing %q", tc.name, err, tc.want)
		}
	}
}

func TestScriptTimeoutFailsOpenAndIsLogged(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "origin")
	}))
	defer origin.Close()
	_, err := p.Scripts.Upsert(ScriptRule{
		Name: "loop", Enabled: true, TimeoutMS: 20,
		Source: `function onRequest(ctx) { while (true) {} }`,
	})
	if err != nil {
		t.Fatalf("upsert script: %v", err)
	}
	resp, err := clientThrough(t, p).Get(origin.URL + "/slow")
	if err != nil {
		t.Fatalf("timed-out script must not break the exchange: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "origin" {
		t.Errorf("body = %q, want untouched origin body", body)
	}
	st := p.Scripts.Stats()
	if st.Errors == 0 || st.LastError == "" {
		t.Errorf("timeout was not observable: %+v", st)
	}
}

func TestScriptRefusesTruncatedRequestBodyRewrite(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	payload := strings.Repeat("x", MaxBodyBytes*2+11)
	var gotLen int
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotLen = len(b)
		fmt.Fprint(w, "ok")
	}))
	defer origin.Close()
	_, err := p.Scripts.Upsert(ScriptRule{
		Name: "body-edit", Enabled: true,
		Source: `function onRequest(ctx) { ctx.setRequestBody('short'); }`,
	})
	if err != nil {
		t.Fatalf("upsert script: %v", err)
	}
	resp, err := clientThrough(t, p).Post(origin.URL+"/upload", "text/plain", strings.NewReader(payload))
	if err != nil {
		t.Fatalf("POST through proxy: %v", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if gotLen != len(payload) {
		t.Errorf("origin received %d bytes, want the full %d", gotLen, len(payload))
	}
	found := false
	for _, l := range p.Scripts.Logs() {
		if l.Level == "error" && strings.Contains(l.Message, "不能安全改写") {
			found = true
		}
	}
	if !found {
		t.Error("refusal was not logged for the operator")
	}
}

func TestScriptMockShortCircuitsConnectTunnel(t *testing.T) {
	p, store := newLoopbackProxy(t)
	_, err := p.Scripts.Upsert(ScriptRule{
		Name: "tunnel-mock", Enabled: true,
		Match: RuleMatch{Host: "blocked.example.com"},
		Source: `function onRequest(ctx) {
			ctx.mock({status: 418, body: 'tunnel mocked'});
		}`,
	})
	if err != nil {
		t.Fatalf("upsert script: %v", err)
	}
	conn, err := net.Dial("tcp", p.ListenAddr())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	fmt.Fprint(conn, "CONNECT blocked.example.com:443 HTTP/1.1\r\nHost: blocked.example.com:443\r\n\r\n")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatalf("read CONNECT response: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 418 || string(body) != "tunnel mocked" {
		t.Errorf("CONNECT response = %d %q, want 418 mocked", resp.StatusCode, body)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || len(recs[0].ScriptHits) != 1 {
		t.Errorf("tunnel script hit not recorded: %+v", recs)
	}
}

func TestScriptAndMockPersistenceAndConfigSet(t *testing.T) {
	dir := t.TempDir()
	scriptsPath := filepath.Join(dir, "scripts.json")
	mocksPath := filepath.Join(dir, "mocks.json")
	p, _ := newLoopbackProxy(t)
	if err := p.Scripts.SetPath(scriptsPath); err != nil {
		t.Fatal(err)
	}
	if err := p.Mocks.SetPath(mocksPath); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Scripts.Upsert(ScriptRule{Name: "persisted", Enabled: true,
		Source: "function onResponse(ctx) { ctx.setRespHeader('X-P', '1'); }"}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Mocks.Upsert(MockRule{Name: "persisted-mock", Enabled: true,
		Match: RuleMatch{Path: "/m"}, Status: 202, Body: "m"}); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{scriptsPath, mocksPath} {
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("persistence file %s missing: %v", path, err)
		}
	}
	reloaded := NewProxy("127.0.0.1:0", NewStore())
	if err := reloaded.Scripts.SetPath(scriptsPath); err != nil {
		t.Fatal(err)
	}
	if err := reloaded.Mocks.SetPath(mocksPath); err != nil {
		t.Fatal(err)
	}
	if len(reloaded.Scripts.List()) != 1 || len(reloaded.Mocks.List()) != 1 {
		t.Fatal("persisted scripts/mocks did not survive a restart")
	}
	cfg := p.Config()
	if len(cfg.Scripts) != 1 || len(cfg.Mocks) != 1 {
		t.Fatal("config set is missing scripts or mocks")
	}
	fresh := NewProxy("127.0.0.1:0", NewStore())
	if err := fresh.ApplyConfig(cfg); err != nil {
		t.Fatalf("ApplyConfig: %v", err)
	}
	if len(fresh.Scripts.List()) != 1 || len(fresh.Mocks.List()) != 1 {
		t.Error("ApplyConfig did not install scripts and mocks")
	}
	bad := cfg
	bad.Mocks = []MockRule{{Name: "bad", Body: "x", Status: 999}}
	if err := fresh.ApplyConfig(bad); err == nil {
		t.Error("ApplyConfig accepted an invalid mock")
	}
	if len(fresh.Mocks.List()) != 1 {
		t.Error("invalid config mutated live mocks")
	}
}

// A script disabled between the request and response halves must not run its
// paired onResponse hook from a stale copy captured before the edit.
func TestPendingResponseHookHonoursLiveScriptState(t *testing.T) {
	m := NewScriptManager()
	r, err := m.Upsert(ScriptRule{
		Name: "paired", Enabled: true,
		Source: `function onRequest(ctx) { ctx.setHeader('X-P', '1'); }
			function onResponse(ctx) { ctx.setRespHeader('X-Paired', '1'); }`,
	})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest("GET", "http://example.com/x", nil)
	resp := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}
	out := m.applyRequest(req, nil, false)
	if len(out.response) != 1 {
		t.Fatalf("paired hook not carried: %+v", out)
	}
	if _, err := m.SetEnabled(r.ID, false); err != nil {
		t.Fatal(err)
	}
	respOut := m.applyResponse(req, resp, []byte("ok"), true, nil, out.response)
	if len(respOut.hits) != 0 || resp.Header.Get("X-Paired") != "" {
		t.Errorf("disabled script still ran onResponse: %+v / %+v", respOut, resp.Header)
	}
	// Re-enabling with edited source must execute the edited hook, not the
	// copy captured at request time.
	if _, err := m.Upsert(ScriptRule{
		ID: r.ID, Name: "paired", Enabled: true,
		Source: `function onRequest(ctx) {} function onResponse(ctx) { ctx.setRespHeader('X-Edited', '1'); }`,
	}); err != nil {
		t.Fatal(err)
	}
	respOut = m.applyResponse(req, resp, []byte("ok"), true, nil, out.response)
	if len(respOut.hits) != 1 || resp.Header.Get("X-Edited") != "1" {
		t.Errorf("edited script was not used: %+v / %+v", respOut, resp.Header)
	}
}
