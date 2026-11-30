package capture

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// echoOrigin reports what the replay actually put on the wire. Asserting on
// the origin (not just on our own Record) is what proves a specified request
// really left the process, rather than merely being stored.
func echoOrigin(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("origin read body: %v", err)
		}
		fmt.Fprintf(w, "method=%s path=%s host=%s specified=%s keep=%s connection=%s body=%s",
			r.Method, r.URL.RequestURI(), r.Host,
			r.Header.Get("X-Specified"), r.Header.Get("X-Keep"),
			r.Header.Get("Connection"), string(body))
	}))
}

func TestReplayCustomSendsSpecifiedRequest(t *testing.T) {
	origin := echoOrigin(t)
	defer origin.Close()
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)

	body := []byte("specified-body-\x00\xff")
	id, err := p.ReplayCustom(ReplaySpec{
		Method:  "put", // normalised to PUT
		URL:     origin.URL + "/specified?a=1",
		Headers: []Header{{Key: "X-Specified", Value: "yes"}},
		Body:    body,
		FromID:  7,
	})
	if err != nil {
		t.Fatalf("ReplayCustom: %v", err)
	}
	rec, ok := store.Get(id)
	if !ok {
		t.Fatalf("replay session #%d missing", id)
	}
	if rec.Source != "replay" || rec.ReplayOf != 7 {
		t.Errorf("provenance = source %q / replayOf %d, want replay / 7", rec.Source, rec.ReplayOf)
	}
	if rec.Method != "PUT" || rec.Path != "/specified?a=1" || rec.Scheme != "http" {
		t.Errorf("record target = %s %s (%s), want PUT /specified?a=1 http",
			rec.Method, rec.Path, rec.Scheme)
	}
	if string(rec.ReqRaw) != string(body) {
		t.Errorf("ReqRaw = % X, want % X", rec.ReqRaw, body)
	}
	if rec.Status != "200" {
		t.Errorf("status = %q, want 200", rec.Status)
	}
	for _, want := range []string{
		"method=PUT", "path=/specified?a=1", "specified=yes",
		"body=specified-body-",
	} {
		if !strings.Contains(rec.RespBody, want) {
			t.Errorf("origin did not see %q: %q", want, rec.RespBody)
		}
	}
}

func TestReplayCustomDropsHopHeadersAndAppliesHostOverride(t *testing.T) {
	origin := echoOrigin(t)
	defer origin.Close()
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)

	_, err := p.ReplayCustom(ReplaySpec{
		Method: "GET",
		URL:    origin.URL + "/hop",
		Host:   "specified.example.com",
		Headers: []Header{
			{Key: "X-Keep", Value: "kept"},
			{Key: "Connection", Value: "close"},
			{Key: "Content-Length", Value: "999"},
			{Key: "Host", Value: "ignored.example.com"},
		},
	})
	if err != nil {
		t.Fatalf("ReplayCustom: %v", err)
	}
	rec := store.Snapshot()[0]
	for _, want := range []string{"host=specified.example.com", "keep=kept", "connection="} {
		if !strings.Contains(rec.RespBody, want) {
			t.Errorf("origin did not see %q: %q", want, rec.RespBody)
		}
	}
	if strings.Contains(rec.RespBody, "connection=close") ||
		strings.Contains(rec.RespBody, "host=ignored.example.com") {
		t.Errorf("hop-by-hop or Host header leaked into the request: %q", rec.RespBody)
	}
}

func TestReplayCustomValidatesSpecBeforeSending(t *testing.T) {
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	cases := []struct {
		name string
		spec ReplaySpec
	}{
		{"empty method", ReplaySpec{URL: "http://example.com/"}},
		{"method with space", ReplaySpec{Method: "GE T", URL: "http://example.com/"}},
		{"method with CJK", ReplaySpec{Method: "获取", URL: "http://example.com/"}},
		{"relative URL", ReplaySpec{Method: "GET", URL: "/only/a/path"}},
		{"no host", ReplaySpec{Method: "GET", URL: "http:///path"}},
		{"unsupported scheme", ReplaySpec{Method: "GET", URL: "ftp://example.com/x"}},
		{"bad header name", ReplaySpec{Method: "GET", URL: "http://example.com/", Headers: []Header{{Key: "Bad Name", Value: "x"}}}},
		{"header injection", ReplaySpec{Method: "GET", URL: "http://example.com/", Headers: []Header{{Key: "X-Test", Value: "a\r\nEvil: 1"}}}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := p.ReplayCustom(tc.spec); err == nil {
				t.Fatal("invalid spec was accepted")
			}
		})
	}
	if store.Len() != 0 {
		t.Errorf("failed validation still created %d pending sessions", store.Len())
	}
}

func TestReplayIDReplaysSpecifiedSession(t *testing.T) {
	origin := echoOrigin(t)
	defer origin.Close()
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	for _, path := range []string{"/one", "/two", "/three"} {
		store.Add(&Record{
			Method: "GET", URL: origin.URL + path, Host: "example.com",
			Path: path, Scheme: "http", Status: "200", Source: "proxy",
			ReqRaw: []byte("original-" + path),
		})
	}

	id, err := p.ReplayID(2, []byte("BODY-FOR-TWO"))
	if err != nil {
		t.Fatalf("ReplayID(2): %v", err)
	}
	if store.Len() != 4 {
		t.Fatalf("replay should add exactly one session, store has %d", store.Len())
	}
	rec, _ := store.Get(id)
	if rec.ReplayOf != 2 {
		t.Errorf("ReplayOf = %d, want 2", rec.ReplayOf)
	}
	if !strings.Contains(rec.RespBody, "path=/two") {
		t.Errorf("replayed the wrong request: %q", rec.RespBody)
	}
	if !strings.Contains(rec.RespBody, "body=BODY-FOR-TWO") {
		t.Errorf("specified body was not sent: %q", rec.RespBody)
	}
}

func TestReplayIDUnknownAndTunnel(t *testing.T) {
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	if _, err := p.ReplayID(99, nil); err == nil || !strings.Contains(err.Error(), "找不到会话") {
		t.Errorf("unknown ID error = %v", err)
	}
	store.Add(&Record{Method: "CONNECT", Host: "example.com:443", Tunnel: true, Status: "TUNNEL"})
	if _, err := p.ReplayID(1, nil); err == nil || !strings.Contains(err.Error(), "无法重放") {
		t.Errorf("tunnel replay error = %v", err)
	}
	if store.Len() != 1 {
		t.Errorf("rejected replays created sessions: %d", store.Len())
	}
}

func TestReplaySpecFromRecordIsDetachedAndRebuildsURL(t *testing.T) {
	headers := []Header{{Key: "X-Source", Value: "captured"}}
	body := []byte{0x01, 0x02}
	r := Record{
		ID: 12, Method: "POST", Host: "api.example.com", Path: "/submit",
		Scheme: "http", ReqHeaders: headers, ReqRaw: body,
	}
	spec := ReplaySpecFromRecord(r, body)
	if spec.URL != "http://api.example.com/submit" {
		t.Errorf("rebuilt URL = %q", spec.URL)
	}
	if spec.FromID != 12 || spec.Method != "POST" {
		t.Errorf("spec lost provenance/method: %+v", spec)
	}
	headers[0].Value = "mutated"
	body[0] = 0xFF
	if spec.Headers[0].Value != "captured" || spec.Body[0] != 0x01 {
		t.Error("spec shares memory with the caller's record")
	}
	if got := r.ReplayLabel(); got != "" {
		t.Errorf("a captured record must not be labelled as a replay, got %q", got)
	}
	replayed := Record{ReplayOf: 12}
	if got := replayed.ReplayLabel(); got != "回放 #12" {
		t.Errorf("ReplayLabel = %q", got)
	}
}
