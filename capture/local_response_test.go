package capture

import (
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/net/http2"
)

// A Block / Map Local body larger than the capture preview must still reach
// the client in full. installLocalResponse reads only MaxBodyBytes+1 bytes for
// the preview; wrapping resp.Body in just that prefix used to truncate the
// reply, and chunked transfer made the short body look like a clean response.
func TestLargeLocalRuleBodyIsForwardedInFull(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "origin reached")
	}))
	defer origin.Close()
	body := strings.Repeat("Z", MaxBodyBytes*2+137)
	if _, err := p.Rules.Upsert(Rule{
		Name: "big plain", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 403, Body: body,
	}); err != nil {
		t.Fatal(err)
	}

	resp, err := clientThrough(t, p).Get(origin.URL + "/blocked")
	if err != nil {
		t.Fatalf("GET through proxy: %v", err)
	}
	got, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading rule response: %v", readErr)
	}
	if resp.StatusCode != 403 || string(got) != body {
		t.Errorf("client got %d and %d bytes, want 403 with the full %d-byte body",
			resp.StatusCode, len(got), len(body))
	}
	if resp.ContentLength != int64(len(body)) || len(resp.TransferEncoding) != 0 {
		t.Errorf("response framing = ContentLength %d / TransferEncoding %v, want an exact length",
			resp.ContentLength, resp.TransferEncoding)
	}

	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 captured session, got %d", len(recs))
	}
	r := recs[0]
	if r.RespSize != len(body) {
		t.Errorf("recorded response size = %d, want %d", r.RespSize, len(body))
	}
	if !r.RespTrunc || len(r.RespBody) != MaxBodyBytes || len(r.RespRaw) != MaxBodyBytes {
		t.Errorf("preview not capped: trunc=%v body=%d raw=%d", r.RespTrunc, len(r.RespBody), len(r.RespRaw))
	}
	var lengthHeader bool
	for _, h := range r.RespHeaders {
		if h.Key == "Content-Length" && h.Value == strconv.Itoa(len(body)) {
			lengthHeader = true
		}
	}
	if !lengthHeader {
		t.Errorf("captured headers lack the exact Content-Length: %+v", r.RespHeaders)
	}
}

// The HTTP/2 writer is a third write-back path; it must not reintroduce the
// truncation or drop the exact length that installLocalResponse now sets.
func TestLargeLocalRuleBodyIsForwardedInFullOverHTTP2(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	body := strings.Repeat("Z", MaxBodyBytes*2+137)
	if _, err := p.Rules.Upsert(Rule{
		Name: "big h2 block", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/blocked"}, Status: 403, Body: body,
	}); err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	cc, err := (&http2.Transport{AllowHTTP: true}).NewClientConn(conn)
	if err != nil {
		t.Fatalf("open h2c client conn: %v", err)
	}
	defer cc.Close()
	req, _ := http.NewRequest("GET", "http://127.0.0.1:1/blocked", nil)
	resp, err := cc.RoundTrip(req)
	if err != nil {
		t.Fatalf("h2c RoundTrip: %v", err)
	}
	got, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading h2 rule response: %v", readErr)
	}
	if resp.StatusCode != 403 || string(got) != body {
		t.Errorf("h2 client got %d and %d bytes, want 403 with the full %d-byte body",
			resp.StatusCode, len(got), len(body))
	}
	if resp.ContentLength != int64(len(body)) {
		t.Errorf("h2 ContentLength = %d, want %d", resp.ContentLength, len(body))
	}
}

// The WebSocket handshake is a fourth write-back path. Its short-circuit used
// to store the whole rule body in the session (no preview cap, no truncation
// flag) and chunk the reply instead of declaring its length.
func TestLargeWSRuleBodyIsForwardedInFull(t *testing.T) {
	ln, _, _ := rawWSOrigin(t, func(http.Header) string { return "" })
	p, store := newLoopbackProxy(t)
	body := strings.Repeat("W", MaxBodyBytes*2+137)
	if _, err := p.Rules.Upsert(Rule{
		Name: "big ws", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/ws"}, Status: 451, Body: body,
	}); err != nil {
		t.Fatal(err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	resp := wsUpgradeResponse(t, br)
	got, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if readErr != nil {
		t.Fatalf("reading WS rule response: %v", readErr)
	}
	if resp.StatusCode != 451 || string(got) != body {
		t.Errorf("client got %d and %d bytes, want 451 with the full %d-byte body",
			resp.StatusCode, len(got), len(body))
	}
	if resp.ContentLength != int64(len(body)) || len(resp.TransferEncoding) != 0 {
		t.Errorf("response framing = ContentLength %d / TransferEncoding %v, want an exact length",
			resp.ContentLength, resp.TransferEncoding)
	}
	recs := store.Snapshot()
	if len(recs) != 1 {
		t.Fatalf("expected 1 captured session, got %d", len(recs))
	}
	r := recs[0]
	if !r.RespTrunc || len(r.RespBody) != MaxBodyBytes || len(r.RespRaw) != MaxBodyBytes {
		t.Errorf("preview not capped: trunc=%v body=%d raw=%d", r.RespTrunc, len(r.RespBody), len(r.RespRaw))
	}
	if r.RespSize != len(body) {
		t.Errorf("recorded response size = %d, want %d", r.RespSize, len(body))
	}
	var found bool
	for _, h := range r.RespHeaders {
		if h.Key == "Content-Length" && h.Value == strconv.Itoa(len(body)) {
			found = true
		}
	}
	if !found {
		t.Errorf("captured headers lack the exact Content-Length: %+v", r.RespHeaders)
	}
}
