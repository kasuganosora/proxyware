package capture

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// connectThrough performs a real CONNECT handshake against the proxy and
// returns the status line and body the client saw. No TLS is involved, so a
// successful tunnel means the proxy really dialled the authority.
func connectThrough(t *testing.T, p *Proxy, authority string) (int, string) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 3*time.Second)
	if err != nil {
		t.Fatalf("dial proxy: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n\r\n", authority, authority); err != nil {
		t.Fatalf("write CONNECT: %v", err)
	}
	// http.ReadResponse treats a response to CONNECT as bodyless (2xx), so a
	// rule's 403 body would never be read. Parse the status line and headers
	// from the wire instead.
	rd := bufio.NewReader(conn)
	line, err := rd.ReadString('\n')
	if err != nil {
		t.Fatalf("read status line: %v", err)
	}
	fields := strings.Fields(line)
	if len(fields) < 2 {
		t.Fatalf("bad status line %q", line)
	}
	status, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Fatalf("bad status %q: %v", fields[1], err)
	}
	contentLength := 0
	for {
		h, err := rd.ReadString('\n')
		if err != nil {
			t.Fatalf("read response headers: %v", err)
		}
		if h == "\r\n" || h == "\n" {
			break
		}
		if strings.HasPrefix(strings.ToLower(h), "content-length:") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(h[len("content-length:"):]))
		}
		if strings.HasPrefix(strings.ToLower(h), "transfer-encoding:") &&
			strings.Contains(strings.ToLower(h), "chunked") {
			t.Fatalf("CONNECT response must carry Content-Length, got %q", strings.TrimSpace(h))
		}
	}
	body := make([]byte, contentLength)
	if contentLength > 0 {
		if _, err := io.ReadFull(rd, body); err != nil {
			t.Fatalf("read CONNECT body: %v", err)
		}
	}
	return status, string(body)
}

func waitForTunnelRecord(t *testing.T, store *Store, want int) []Record {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		recs := store.Snapshot()
		if len(recs) >= want && recs[want-1].Status != "..." {
			return recs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("session %d never completed: %+v", want, store.Snapshot())
	return nil
}

// A block rule created from a CONNECT session must actually stop the tunnel,
// and the session list must show the 403 rather than a misleading "TUNNEL".
func TestBlockRuleStopsConnectTunnel(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	_, err := p.Rules.Upsert(Rule{
		Name: "屏蔽 blocked.example:443", Enabled: true, Kind: RuleBlock,
		Match:  RuleMatch{Path: "blocked.example:443", Method: "CONNECT"},
		Status: 403, Body: "blocked by Proxyware",
	})
	if err != nil {
		t.Fatal(err)
	}

	status, body := connectThrough(t, p, "blocked.example:443")
	if status != 403 || body != "blocked by Proxyware" {
		t.Errorf("blocked CONNECT returned %d %q, want 403 with the rule body", status, body)
	}
	recs := waitForTunnelRecord(t, store, 1)
	r := recs[0]
	if r.Status != "403" || r.StatusLabel() == "TUNNEL" {
		t.Errorf("record status = %q / label = %q, want a visible 403", r.Status, r.StatusLabel())
	}
	if r.Tunnel {
		t.Error("a CONNECT that never established a tunnel must not stay marked as Tunnel")
	}
	if len(r.RuleHits) != 1 || r.RuleHits[0] != "屏蔽 blocked.example:443" {
		t.Errorf("rule hits = %v", r.RuleHits)
	}
	if r.RespBody != "blocked by Proxyware" || r.RespSize != len("blocked by Proxyware") {
		t.Errorf("captured response = %q / size %d", r.RespBody, r.RespSize)
	}
	var ruleHeader bool
	for _, h := range r.RespHeaders {
		if h.Key == "X-Proxyware-Rule" && h.Value == "屏蔽 blocked.example:443" {
			ruleHeader = true
		}
	}
	if !ruleHeader {
		t.Errorf("synthetic response headers not captured: %+v", r.RespHeaders)
	}

	// An unrelated authority still reaches the exchange path and can dial.
	authority := strings.TrimPrefix(origin.URL, "http://")
	status, _ = connectThrough(t, p, authority)
	if status != 200 {
		t.Errorf("unrelated CONNECT returned %d, want 200 Connection Established", status)
	}
}

// Map Remote has a real meaning for CONNECT: the dial target changes.
func TestMapRemoteRuleRetargetsConnectTunnel(t *testing.T) {
	p, store := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer origin.Close()
	target := strings.TrimPrefix(origin.URL, "http://")
	_, err := p.Rules.Upsert(Rule{
		Name: "map to local", Enabled: true, Kind: RuleMapRemote,
		Match:      RuleMatch{Path: "unreachable.example:443", Method: "CONNECT"},
		TargetHost: target,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Rewrite has no meaning on an opaque tunnel; it must be reported as
	// ignored rather than silently treated as a hit that did something.
	if _, err := p.Rules.Upsert(Rule{
		Name: "tunnel rewrite", Enabled: true, Kind: RuleRewrite,
		Match:      RuleMatch{Path: "unreachable.example:443", Method: "CONNECT"},
		SetHeaders: map[string]string{"X-A": "1"},
	}); err != nil {
		t.Fatal(err)
	}

	// unreachable.example:443 cannot be dialled; only the rule can make this 200.
	status, _ := connectThrough(t, p, "unreachable.example:443")
	if status != 200 {
		t.Fatalf("mapped CONNECT returned %d, want 200", status)
	}
	recs := waitForTunnelRecord(t, store, 1)
	if got, want := recs[0].Reason, "HTTPS tunnel mapped to "+target+" · 忽略 1 条改写规则"; got != want {
		t.Errorf("reason = %q, want %q", got, want)
	}
	if len(recs[0].RuleHits) != 1 || recs[0].RuleHits[0] != "map to local" {
		t.Errorf("rule hits = %v", recs[0].RuleHits)
	}
	if !recs[0].Tunnel {
		t.Error("an established tunnel should keep Tunnel=true")
	}
}

// CONNECT's url.URL has only Host set, so RequestURI() is "/". Path rules
// must match the authority for tunnels and never fire on plain HTTP.
func TestTunnelRuleMatchUsesAuthority(t *testing.T) {
	req, err := http.ReadRequest(bufio.NewReader(strings.NewReader(
		"CONNECT api.example.com:443 HTTP/1.1\r\nHost: api.example.com:443\r\n\r\n")))
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		match RuleMatch
		want  bool
	}{
		{RuleMatch{Path: "api.example.com:443"}, true},
		{RuleMatch{Path: "api.example.*"}, true},
		{RuleMatch{Path: "/api"}, false},
		{RuleMatch{Host: "EXAMPLE.com", Method: "CONNECT"}, true},
		{RuleMatch{Method: "GET"}, false},
	}
	for _, c := range cases {
		if got := c.match.matchesTunnel(req); got != c.want {
			t.Errorf("matchesTunnel(%+v) = %v, want %v", c.match, got, c.want)
		}
	}

	set := NewRuleSet()
	if _, err := set.Upsert(Rule{Name: "block", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "api.example.com:443", Method: "CONNECT"}, Status: 403}); err != nil {
		t.Fatal(err)
	}
	if _, err := set.Upsert(Rule{Name: "rewrite", Enabled: true, Kind: RuleRewrite,
		Match: RuleMatch{Path: "api.example.com:443"}, SetHeaders: map[string]string{"X-A": "1"}}); err != nil {
		t.Fatal(err)
	}
	d := set.ApplyTunnel(req)
	if d.Resp == nil || d.Resp.StatusCode != 403 {
		t.Errorf("ApplyTunnel did not short-circuit: %+v", d)
	}
	if len(d.Hits) != 1 || d.Hits[0] != "block" {
		t.Errorf("hits = %v, want only the effective rule", d.Hits)
	}
	// A second decision without the block rule proves Rewrite is reported as
	// ignored instead of being recorded as a hit that changed nothing.
	if _, err := set.Remove(set.List()[0].ID); err != nil {
		t.Fatal(err)
	}
	d = set.ApplyTunnel(req)
	if d.Resp != nil || len(d.Hits) != 0 || len(d.Ignored) != 1 || d.Ignored[0] != "rewrite" {
		t.Errorf("rewrite decision = %+v, want one ignored rule and no hits", d)
	}
	if req.Header.Get("X-A") != "" {
		t.Error("ApplyTunnel must not mutate the CONNECT handshake headers")
	}
}

// A rule pinned to CONNECT must not shadow an ordinary HTTP request whose
// path happens to contain the same string.
func TestTunnelBlockRuleDoesNotFireOnPlainHTTP(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "origin reached")
	}))
	defer origin.Close()
	if _, err := p.Rules.Upsert(Rule{
		Name: "tunnel only", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "api.example.com:443", Method: "CONNECT"}, Status: 403,
	}); err != nil {
		t.Fatal(err)
	}
	resp, err := clientThrough(t, p).Get(origin.URL + "/api.example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "origin reached" {
		t.Errorf("plain HTTP returned %d %q", resp.StatusCode, body)
	}
}

// A rule body larger than net/http's write buffer must still reach the client
// in full and with a usable Content-Length; the session keeps only a preview.
func TestLargeTunnelRuleBodyIsForwardedInFull(t *testing.T) {
	p, store := newLoopbackProxy(t)
	body := strings.Repeat("Z", MaxBodyBytes*2+137)
	if _, err := p.Rules.Upsert(Rule{
		Name: "big tunnel block", Enabled: true, Kind: RuleBlock,
		Match:  RuleMatch{Path: "big.example:443", Method: "CONNECT"},
		Status: 403, Body: body,
	}); err != nil {
		t.Fatal(err)
	}
	status, got := connectThrough(t, p, "big.example:443")
	if status != 403 || got != body {
		t.Errorf("client got %d and %d bytes, want 403 and the full %d-byte rule body",
			status, len(got), len(body))
	}
	r := waitForTunnelRecord(t, store, 1)[0]
	if r.RespSize != len(body) {
		t.Errorf("recorded response size = %d, want %d", r.RespSize, len(body))
	}
	if !r.RespTrunc || len(r.RespBody) != MaxBodyBytes || len(r.RespRaw) != MaxBodyBytes {
		t.Errorf("preview not capped: trunc=%v body=%d raw=%d", r.RespTrunc, len(r.RespBody), len(r.RespRaw))
	}
}
