package capture

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestWSFrameInjectionAndBreakpointOnRealConnection(t *testing.T) {
	received := make(chan string, 8)
	// Install the injection rule before the first frame can be relayed.
	p, store := newLoopbackProxy(t)
	if err := p.SetWSFrameRules([]WSFrameRule{{
		Name: "greeting", Direction: "server", Payload: "injected", Once: true,
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		ID: "bp-frame", Name: "帧编辑", Enabled: true, Phase: BreakFrame,
		Direction: "client", Opcode: 1,
	}); err != nil {
		t.Fatal(err)
	}
	p.Breakpoints.SetTimeout(3 * time.Second)

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			mt, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			select {
			case received <- string(msg):
			default:
			}
			if err := c.WriteMessage(mt, append([]byte("echo:"), msg...)); err != nil {
				return
			}
		}
	}))
	defer origin.Close()

	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	u, _ := url.Parse(origin.URL)
	fmt.Fprintf(conn, "GET %s/ws HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", origin.URL, u.Host)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: "GET"})
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade = %s", resp.Status)
	}

	// The server-side injection is written before any peer frame.
	if got := readWSFrame(t, br); got != "injected" {
		t.Fatalf("first frame = %q, want the injected frame", got)
	}
	// A client frame pauses; the "operator" edits the payload in the same
	// paused view used by HTTP breakpoints.
	if _, err := conn.Write(maskedTextFrame("hello")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	var pendingID string
	for time.Now().Before(deadline) {
		list := p.Breakpoints.PendingList()
		if len(list) > 0 {
			pendingID = list[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if pendingID == "" {
		t.Fatal("frame breakpoint did not pause the frame")
	}
	list := p.Breakpoints.PendingList()
	if list[0].Phase != "frame" || list[0].Body != "hello" {
		t.Fatalf("pending frame = %+v", list[0])
	}
	if !p.Breakpoints.Resolve(pendingID, BreakContinue, BreakEdit{Body: []byte("edited"), BodyEdited: true}) {
		t.Fatal("resolve failed")
	}
	if got := readWSFrame(t, br); got != "echo:edited" {
		t.Errorf("echo = %q, want the edited payload", got)
	}
	select {
	case got := <-received:
		if got != "edited" {
			t.Errorf("origin received %q", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("origin never received the edited frame")
	}
	recs := waitForFrames(t, store, 3)
	var injected bool
	for i := range recs {
		for _, f := range recs[i].Frames {
			if f.Injected && f.Payload == "injected" {
				injected = true
			}
		}
	}
	if !injected {
		t.Error("injected frame is not marked in the session")
	}
}

func TestWSFrameBreakpointDropDoesNotForward(t *testing.T) {
	received := make(chan string, 4)
	p, _ := newLoopbackProxy(t)
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		ID: "bp-drop", Name: "丢帧", Enabled: true, Phase: BreakFrame, Direction: "client",
	}); err != nil {
		t.Fatal(err)
	}
	p.Breakpoints.SetTimeout(3 * time.Second)
	_ = received // the origin below records its own arrivals

	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			select {
			case received <- string(msg):
			default:
			}
		}
	}))
	defer origin.Close()
	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	u, _ := url.Parse(origin.URL)
	fmt.Fprintf(conn, "GET %s/ws HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", origin.URL, u.Host)
	br := bufio.NewReader(conn)
	if _, err := http.ReadResponse(br, &http.Request{Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Write(maskedTextFrame("drop-me")); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if list := p.Breakpoints.PendingList(); len(list) > 0 {
			p.Breakpoints.Resolve(list[0].ID, BreakDrop, BreakEdit{})
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	select {
	case got := <-received:
		t.Errorf("dropped frame reached the origin: %q", got)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestWSFrameRuleValidationAndConfigRoundTrip(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	for _, bad := range [][]WSFrameRule{
		{{Direction: "upstream", Payload: "x"}},
		{{Opcode: 9, Payload: "x"}},
		{{Payload: ""}},
	} {
		if err := p.SetWSFrameRules(bad); err == nil {
			t.Errorf("accepted invalid rule %+v", bad)
		}
	}
	rules := []WSFrameRule{{Name: "ping", Host: "*.example.com", Direction: "client", Payload: "hi", Once: true}}
	if err := p.SetWSFrameRules(rules); err != nil {
		t.Fatal(err)
	}
	if got := p.WSFrameRules(); len(got) != 1 || got[0].Opcode != 1 {
		t.Errorf("normalised rules = %+v", got)
	}
	if err := p.InjectWSFrame(0, "client", "x"); err == nil {
		t.Error("injection with an invalid session ID was accepted")
	}
	if err := p.InjectWSFrame(7, "both", "x"); err == nil {
		t.Error("injection with an invalid direction was accepted")
	}
	if err := p.InjectWSFrame(7, "client", "auto"); err == nil {
		t.Error("injection into a session that never upgraded was accepted")
	}
	p.queueWSInjections(7, "example.com") // handshake installed the session
	if err := p.InjectWSFrame(7, "client", "auto"); err != nil {
		t.Fatal(err)
	}
	if got := p.takeWSInjections(7, "client"); len(got) != 1 || string(got[0].payload) != "auto" {
		t.Errorf("queued injection = %+v", got)
	}
	p.forgetWSInjections(7)
	if err := p.InjectWSFrame(7, "client", "late"); err == nil {
		t.Error("injection into a closed session was accepted")
	}

	cfg := p.Config()
	if len(cfg.WSInjects) != 1 {
		t.Fatalf("config set lost the rules: %+v", cfg)
	}
	data, _ := json.Marshal(cfg)
	var parsed ProxyConfig
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if err := p.ApplyConfig(parsed); err != nil {
		t.Fatal(err)
	}
	if p.Status().WSFrameRules != 1 {
		t.Error("status does not report the injection rules")
	}
}

// A relay blocked in a stream read cannot drain an injection queue until the
// peer sends another frame. The imperative API must instead write to the live
// relay output immediately, or a GUI "send" on an idle socket does nothing.
func TestWSImperativeInjectionOnIdleSocket(t *testing.T) {
	received := make(chan string, 8)
	p, store := newLoopbackProxy(t)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close()
		for {
			_, msg, err := c.ReadMessage()
			if err != nil {
				return
			}
			select {
			case received <- string(msg):
			default:
			}
		}
	}))
	defer origin.Close()

	conn, err := net.DialTimeout("tcp", p.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
	u, _ := url.Parse(origin.URL)
	fmt.Fprintf(conn, "GET %s/ws HTTP/1.1\r\n"+
		"Host: %s\r\n"+
		"Upgrade: websocket\r\n"+
		"Connection: Upgrade\r\n"+
		"Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"+
		"Sec-WebSocket-Version: 13\r\n\r\n", origin.URL, u.Host)
	br := bufio.NewReader(conn)
	if _, err := http.ReadResponse(br, &http.Request{Method: "GET"}); err != nil {
		t.Fatal(err)
	}
	var id int
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if recs := store.Snapshot(); len(recs) > 0 {
			id = recs[0].ID
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if id == 0 {
		t.Fatal("no WebSocket session was recorded")
	}

	// No peer frame has been sent at this point: the socket is idle.
	if err := p.InjectWSFrame(id, "server", "from-server"); err != nil {
		t.Fatalf("server injection: %v", err)
	}
	if got := readWSFrame(t, br); got != "from-server" {
		t.Fatalf("client received %q, want the injected server frame", got)
	}
	if err := p.InjectWSFrame(id, "client", "from-client"); err != nil {
		t.Fatalf("client injection: %v", err)
	}
	select {
	case got := <-received:
		if got != "from-client" {
			t.Errorf("origin received %q, want the injected client frame", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("idle socket never received the injected client frame")
	}
	// The frame lock must not corrupt the stream: a normal peer frame still
	// arrives intact after both injections.
	if _, err := conn.Write(maskedTextFrame("still-alive")); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-received:
		if got != "still-alive" {
			t.Errorf("origin received %q after injection", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("normal frame no longer reaches the origin")
	}
	recs := waitForFrames(t, store, 3)
	var injected int
	for i := range recs {
		for _, f := range recs[i].Frames {
			if f.Injected {
				injected++
			}
		}
	}
	if injected < 2 {
		t.Errorf("session shows %d injected frames, want 2: %+v", injected, recs)
	}
}

// Both relays call repeatWSInjections before each forwarded frame, but each
// one may only enqueue its own direction: otherwise a "both" rule is drained
// twice (once by each relay) and every peer frame triggers duplicate frames.
func TestWSRepeatRulesAreScopedToOneRelayDirection(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.SetWSFrameRules([]WSFrameRule{{
		Name: "tick", Direction: "both", Payload: "tick",
	}}); err != nil {
		t.Fatal(err)
	}
	const id, host = 7, "example.com"
	for round := 0; round < 4; round++ {
		p.repeatWSInjections(id, host, "client")
		if got := p.takeWSInjections(id, "client"); len(got) != 1 || string(got[0].payload) != "tick" {
			t.Fatalf("round %d: client relay drained %+v, want one tick", round, got)
		}
		p.repeatWSInjections(id, host, "server")
		if got := p.takeWSInjections(id, "server"); len(got) != 1 || string(got[0].payload) != "tick" {
			t.Fatalf("round %d: server relay drained %+v, want one tick", round, got)
		}
	}
	p.wsFrames.mu.Lock()
	left := len(p.wsFrames.pending[id])
	p.wsFrames.mu.Unlock()
	if left != 0 {
		t.Errorf("%d injections leaked into the other direction's queue", left)
	}
}

func TestEncodeWSFrameMaskingRules(t *testing.T) {
	client, err := encodeWSFrame(1, []byte("abc"), true)
	if err != nil {
		t.Fatal(err)
	}
	if client[1]&0x80 == 0 {
		t.Error("client frame is not masked")
	}
	mask := client[2:6]
	for i := 0; i < 3; i++ {
		if client[6+i]^mask[i%4] != "abc"[i] {
			t.Error("client frame payload was not masked correctly")
		}
	}
	server, err := encodeWSFrame(1, []byte("abc"), false)
	if err != nil {
		t.Fatal(err)
	}
	if server[1]&0x80 != 0 || string(server[2:]) != "abc" {
		t.Errorf("server frame = %v", server)
	}
	if _, err := encodeWSFrame(9, []byte("x"), false); err == nil {
		t.Error("control opcode was accepted for injection")
	}
	long, err := encodeWSFrame(2, []byte(strings.Repeat("x", 300)), true)
	if err != nil || long[1]&0x7f != 126 {
		t.Errorf("extended length encoding failed: %v %v", long[:2], err)
	}
}
