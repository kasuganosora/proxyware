package capture

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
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
