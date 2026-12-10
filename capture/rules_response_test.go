package capture

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestRuleValidateRejectsBadResponseRewrites(t *testing.T) {
	base := Rule{Name: "r", Enabled: true, Kind: RuleRewrite}
	for _, bad := range []Rule{
		func() Rule { r := base; r.StatusRewrite = 99; return r }(),
		func() Rule { r := base; r.SetRespHeaders = map[string]string{"Bad Key": "x"}; return r }(),
		func() Rule { r := base; r.DelRespHeaders = []string{"X:Inject"}; return r }(),
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("invalid response rewrite accepted: %+v", bad)
		}
	}
	good := base
	good.StatusRewrite = 418
	good.SetRespHeaders = map[string]string{"X-Rewritten": "yes"}
	good.DelRespHeaders = []string{"X-Old"}
	good.BodyRewrite = "new body"
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
	if !good.hasResponseRewrite() || base.hasResponseRewrite() {
		t.Error("hasResponseRewrite misclassified a rule")
	}
}

func TestApplyResponseRewritesHeadersStatusAndBody(t *testing.T) {
	resp := &http.Response{
		StatusCode: 200, Status: "200 OK",
		Header: http.Header{
			"X-Old":             []string{"keep?"},
			"Content-Type":      []string{"text/plain"},
			"Transfer-Encoding": []string{"chunked"},
		},
		Body:             io.NopCloser(strings.NewReader("the original upstream body")),
		ContentLength:    -1,
		TransferEncoding: []string{"chunked"},
	}
	req, _ := http.NewRequest("GET", "http://api.example.com/x", nil)
	set := NewRuleSet()
	if _, err := set.Upsert(Rule{
		Name: "rewrite-response", Enabled: true, Kind: RuleRewrite,
		Match:          RuleMatch{Host: "api.example.com"},
		SetRespHeaders: map[string]string{"X-Rewritten": "yes"},
		DelRespHeaders: []string{"X-Old"},
		StatusRewrite:  418,
		BodyRewrite:    "replaced",
	}); err != nil {
		t.Fatal(err)
	}
	hits := set.ApplyResponse(req, resp)
	if len(hits) != 1 || hits[0] != "rewrite-response" {
		t.Fatalf("hits = %v", hits)
	}
	if resp.StatusCode != 418 || resp.Header.Get("X-Rewritten") != "yes" ||
		resp.Header.Get("X-Old") != "" {
		t.Fatalf("status/headers not rewritten: %d %+v", resp.StatusCode, resp.Header)
	}
	if resp.ContentLength != int64(len("replaced")) || resp.Header.Get("Content-Length") != "8" ||
		len(resp.TransferEncoding) != 0 || resp.Header.Get("Transfer-Encoding") != "" {
		t.Fatalf("framing inconsistent after body rewrite: CL=%d TE=%v H=%+v",
			resp.ContentLength, resp.TransferEncoding, resp.Header)
	}
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body) != "replaced" {
		t.Fatalf("body = %q, %v", body, err)
	}
}

func TestApplyResponseDoesNotDoubleCountRequestRules(t *testing.T) {
	set := NewRuleSet()
	if _, err := set.Upsert(Rule{
		Name: "rewrite-request", Enabled: true, Kind: RuleRewrite,
		SetHeaders: map[string]string{"X-Test": "1"},
	}); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest("GET", "http://api.example.com/x", nil)
	resp := &http.Response{StatusCode: 200, Header: make(http.Header),
		Body: io.NopCloser(strings.NewReader("ok")), ContentLength: 2}
	if hits := set.ApplyResponse(req, resp); len(hits) != 0 {
		t.Errorf("request-only rule reported as a response hit: %v", hits)
	}
	// Rule hits from both phases must appear once each on a real capture.
	if _, err := set.Upsert(Rule{
		Name: "rewrite-both", Enabled: true, Kind: RuleRewrite,
		SetHeaders:     map[string]string{"X-Test": "2"},
		SetRespHeaders: map[string]string{"X-Response": "yes"},
	}); err != nil {
		t.Fatal(err)
	}
	if hits := set.ApplyResponse(req, resp); len(hits) != 1 || hits[0] != "rewrite-both" {
		t.Errorf("response phase hits = %v", hits)
	}
}

func TestResponseRewriteThroughProxy(t *testing.T) {
	payload := bytes.Repeat([]byte("upstream-"), 4096) // chunked, larger than the preview
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Origin", "yes")
		// Deliberately chunked: no Content-Length, so a rewritten body must
		// install its own exact length instead of reusing the old framing.
		w.Header().Set("Transfer-Encoding", "chunked")
		_, _ = w.Write(payload)
	}))
	t.Cleanup(origin.Close)
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "replace-response", Enabled: true, Kind: RuleRewrite,
		Match:          RuleMatch{Host: "127.0.0.1"},
		SetRespHeaders: map[string]string{"X-Rewritten": "yes"},
		DelRespHeaders: []string{"X-Origin"},
		StatusRewrite:  203,
		BodyRewrite:    "rewritten body",
	}); err != nil {
		t.Fatal(err)
	}
	client := clientThrough(t, p)
	resp, err := client.Get(origin.URL + "/rewrite")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != 203 || string(body) != "rewritten body" {
		t.Fatalf("client saw %d %q", resp.StatusCode, body)
	}
	if resp.Header.Get("X-Rewritten") != "yes" || resp.Header.Get("X-Origin") != "" {
		t.Errorf("response headers not rewritten: %+v", resp.Header)
	}
	rec := store.Snapshot()[0]
	if rec.Status != "203" || rec.RespSize != len("rewritten body") ||
		!strings.Contains(rec.RespBody, "rewritten body") {
		t.Fatalf("record disagrees with the client: %+v", rec)
	}
	if len(rec.RuleHits) != 1 || rec.RuleHits[0] != "replace-response" {
		t.Errorf("rule hits = %v", rec.RuleHits)
	}
}
