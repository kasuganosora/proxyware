package capture

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// rawWSOrigin writes the 101 handshake and the first frame in a single TCP
// write, which is exactly the shape that exposes buffered-reader byte loss.
// The first frame reports the handshake headers the origin actually received,
// so rules, breakpoint edits and hop-by-hop headers can all be asserted.
func rawWSOrigin(t *testing.T, payload func(http.Header) string) (net.Listener, *atomic.Int64, <-chan http.Header) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int64
	headers := make(chan http.Header, 8)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return
				}
				seen := req.Header.Clone()
				// http.ReadRequest moves Host out of Header; put it back so
				// tests can assert the authority the origin actually saw.
				seen.Set("Host", req.Host)
				headers <- seen
				text := payload(seen)
				frame := append([]byte{0x81, byte(len(text))}, []byte(text)...)
				_, _ = c.Write(append([]byte(
					"HTTP/1.1 101 Switching Protocols\r\n"+
						"Upgrade: websocket\r\n"+
						"Connection: Upgrade\r\n"+
						"Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"), frame...))
				_, _ = io.Copy(io.Discard, c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln, &accepts, headers
}

func wsClientHandshake(t *testing.T, p *Proxy, origin string) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	fmt.Fprintf(conn, "GET http://%s/ws HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", origin, origin)
	return conn, bufio.NewReader(conn)
}

func wsUpgradeResponse(t *testing.T, br *bufio.Reader) *http.Response {
	t.Helper()
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatalf("read upgrade response: %v", err)
	}
	return resp
}

// The handshake reader may prefetch the first frame. Relay must keep reading
// from that same reader, and the frame must appear in the session inspector.
func TestWebSocketFirstFrameInHandshakeWrite(t *testing.T) {
	ln, accepts, _ := rawWSOrigin(t, func(http.Header) string { return "greeting" })
	p, store := newLoopbackProxy(t)
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	if resp := wsUpgradeResponse(t, br); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %s", resp.Status)
	}
	if got := readWSFrame(t, br); got != "greeting" {
		t.Fatalf("first server frame = %q, want greeting", got)
	}
	if accepts.Load() != 1 {
		t.Errorf("origin accepted %d connections, want 1", accepts.Load())
	}
	recs := waitForFrames(t, store, 1)
	found := false
	for i := range recs {
		for _, f := range recs[i].Frames {
			if f.Direction == "server" && f.Payload == "greeting" {
				found = true
			}
		}
	}
	if !found {
		t.Errorf("first frame was not captured: %+v", recs)
	}
}

// A Block rule must short-circuit the handshake before any upstream dial.
func TestWebSocketBlockRuleShortCircuitsHandshake(t *testing.T) {
	ln, accepts, _ := rawWSOrigin(t, func(http.Header) string { return "never" })
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "屏蔽 WS", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Path: "/ws"}, Status: 451, Body: "ws blocked",
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	resp := wsUpgradeResponse(t, br)
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 451 || string(body) != "ws blocked" {
		t.Fatalf("rule response = %s %q", resp.Status, body)
	}
	if resp.Header.Get("X-Proxyware-Rule") != "屏蔽 WS" {
		t.Errorf("rule header missing: %+v", resp.Header)
	}
	if accepts.Load() != 0 {
		t.Errorf("origin was dialed %d times", accepts.Load())
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Status != "451" || len(recs[0].RuleHits) != 1 ||
		recs[0].RuleHits[0] != "屏蔽 WS" || recs[0].RespBody != "ws blocked" {
		t.Errorf("short-circuit not recorded: %+v", recs)
	}
}

// A rewrite rule edits end-to-end headers while Upgrade/Connection survive.
func TestWebSocketRewriteRuleReachesHandshake(t *testing.T) {
	ln, _, _ := rawWSOrigin(t, func(h http.Header) string {
		return fmt.Sprintf("debug=%s|upgrade=%s|connection=%s",
			h.Get("X-Debug"), h.Get("Upgrade"), h.Get("Connection"))
	})
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "注入调试头", Enabled: true, Kind: RuleRewrite,
		Match: RuleMatch{Path: "/ws"}, SetHeaders: map[string]string{"X-Debug": "1"},
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	if resp := wsUpgradeResponse(t, br); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %s", resp.Status)
	}
	if got := readWSFrame(t, br); got != "debug=1|upgrade=websocket|connection=Upgrade" {
		t.Errorf("origin saw %q; rewrite or hop headers are broken", got)
	}
	recs := waitForFrames(t, store, 1)
	if len(recs[0].RuleHits) != 1 || recs[0].RuleHits[0] != "注入调试头" {
		t.Errorf("rewrite hit not recorded: %+v", recs[0].RuleHits)
	}
}

// A request breakpoint replaces the header map; the handshake hop headers must
// still be restored from the original request, or the upgrade would fail.
func TestWebSocketRequestBreakpointEditsHandshake(t *testing.T) {
	ln, _, _ := rawWSOrigin(t, func(h http.Header) string {
		return fmt.Sprintf("edited=%s|upgrade=%s", h.Get("X-Edited"), h.Get("Upgrade"))
	})
	p, store := newLoopbackProxy(t)
	p.Breakpoints.SetTimeout(3 * time.Second)
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		Name: "暂停 WS", Enabled: true, Phase: BreakRequest, Path: "/ws",
	}); err != nil {
		t.Fatalf("upsert breakpoint: %v", err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	pending := waitForPending(t, p.Breakpoints, 1)
	if !p.Breakpoints.Resolve(pending[0].ID, BreakContinue, BreakEdit{
		Headers: []Header{{Key: "X-Edited", Value: "yes"}},
	}) {
		t.Fatal("Resolve returned false")
	}
	if resp := wsUpgradeResponse(t, br); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %s", resp.Status)
	}
	if got := readWSFrame(t, br); got != "edited=yes|upgrade=websocket" {
		t.Errorf("origin saw %q; breakpoint edit or hop headers are broken", got)
	}
	recs := waitForFrames(t, store, 1)
	if recs[0].Breakpoint != "暂停 WS" {
		t.Errorf("breakpoint not recorded: %+v", recs[0])
	}
}

// Map Remote must redirect the TCP dial, not just rewrite the recorded URL.
func TestWebSocketMapRemoteRedirectsHandshake(t *testing.T) {
	ln, accepts, _ := rawWSOrigin(t, func(http.Header) string { return "from-original" })
	target, _, headers := rawWSOrigin(t, func(http.Header) string { return "from-target" })
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "WS 映射", Enabled: true, Kind: RuleMapRemote,
		Match: RuleMatch{Path: "/ws"}, TargetHost: target.Addr().String(),
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	if resp := wsUpgradeResponse(t, br); resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("status = %s", resp.Status)
	}
	if got := readWSFrame(t, br); got != "from-target" {
		t.Fatalf("frame = %q, want from-target", got)
	}
	if accepts.Load() != 0 {
		t.Errorf("original origin accepted %d connections", accepts.Load())
	}
	select {
	case h := <-headers:
		if h.Get("Host") != target.Addr().String() {
			t.Errorf("Host header = %q, want mapped authority", h.Get("Host"))
		}
	case <-time.After(time.Second):
		t.Error("mapped origin never received a handshake")
	}
	recs := waitForFrames(t, store, 1)
	if len(recs[0].RuleHits) != 1 || recs[0].RuleHits[0] != "WS 映射" {
		t.Errorf("map remote hit not recorded: %+v", recs[0].RuleHits)
	}
}

// A TLS target for a plain ws:// upgrade would send a plaintext handshake to
// a TLS port; refuse with a readable error instead of hanging.
func TestWebSocketMapRemoteToTLSIsRejected(t *testing.T) {
	ln, accepts, _ := rawWSOrigin(t, func(http.Header) string { return "never" })
	p, store := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		Name: "错误映射", Enabled: true, Kind: RuleMapRemote,
		Match: RuleMatch{Path: "/ws"}, TargetHost: "example.invalid", TargetScheme: "https",
	}); err != nil {
		t.Fatalf("upsert rule: %v", err)
	}
	_, br := wsClientHandshake(t, p, ln.Addr().String())
	resp := wsUpgradeResponse(t, br)
	if resp.StatusCode != http.StatusBadGateway {
		t.Fatalf("status = %s, want 502", resp.Status)
	}
	if accepts.Load() != 0 {
		t.Errorf("origin was dialed %d times", accepts.Load())
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Status != "ERR" || recs[0].Err == "" {
		t.Errorf("rejection not recorded as an error: %+v", recs)
	}
	if !strings.Contains(recs[0].Err, "wss") {
		t.Errorf("error does not explain the unsupported wss upstream: %q", recs[0].Err)
	}
}
