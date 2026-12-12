package panel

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
	localcapture "proxyware/capture"
)

// newWSInjectSession opens a real upgraded connection through the controller's
// proxy. The GUI send box acts on a selected store record, so a hand-built
// Record would not prove that the wiring reaches a live relay.
func newWSInjectSession(t *testing.T, c *Controller) (net.Conn, <-chan string) {
	t.Helper()
	if err := c.proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	t.Cleanup(func() { _ = c.proxy.Stop() })
	received := make(chan string, 8)
	upgrader := websocket.Upgrader{CheckOrigin: func(*http.Request) bool { return true }}
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			return
		}
		defer conn.Close()
		for {
			_, msg, err := conn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case received <- string(msg):
			default:
			}
		}
	}))
	t.Cleanup(origin.Close)

	conn, err := net.DialTimeout("tcp", c.proxy.ListenAddr(), 4*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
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
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		c.refresh()
		if len(c.records) > 0 {
			c.selected = 0
			return conn, received
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("no WebSocket session reached the GUI store")
	return nil, nil
}

func TestWSGUISendBoxInjectsOnLiveSession(t *testing.T) {
	c := newKernelController(t)
	_, received := newWSInjectSession(t, c)
	c.setView("ws")
	if c.view != "ws" || !c.extraViewsActive() {
		t.Fatalf("WS view is not active: %q", c.view)
	}
	c.ex.wsPayload.SetValue("from-gui")
	c.sendWSFrameFromGUI()
	select {
	case got := <-received:
		if got != "from-gui" {
			t.Errorf("origin received %q, want the GUI payload", got)
		}
	case <-time.After(2 * time.Second):
		t.Error("GUI send box did not reach the live WebSocket")
	}

	// Direction toggling is a GUI-state change that must reach the kernel
	// argument on the next send.
	c.toggleWSDirection()
	if c.ex.wsDir != "server" || !strings.Contains(c.ex.wsDirection.Content(), "服务端") {
		t.Errorf("direction toggle = %q / %q", c.ex.wsDir, c.ex.wsDirection.Content())
	}
	if !strings.Contains(c.ex.wsInfo.Text(), "服务端") {
		t.Errorf("view hint did not follow the direction: %q", c.ex.wsInfo.Text())
	}

	// An ordinary HTTP session must be rejected rather than leaving a frame
	// queued on an ID that no relay will ever drain.
	c.records = []localcapture.Record{{ID: 9999, Proto: "HTTP/1.1"}}
	c.selected = 0
	c.ex.wsPayload.SetValue("should-not-send")
	c.sendWSFrameFromGUI()
	select {
	case got := <-received:
		t.Errorf("non-WebSocket session received %q", got)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestWSGUIRulesRoundTripThroughConfigSet(t *testing.T) {
	c := newKernelController(t)
	_, _ = newWSInjectSession(t, c)
	c.setView("ws")
	c.ex.wsPayload.SetValue(`{"kind":"gui"}`)
	c.saveWSFrameRuleFromGUI()
	rules := c.proxy.WSFrameRules()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v", rules)
	}
	if !rules[0].Once || rules[0].Direction != "client" || rules[0].Payload != `{"kind":"gui"}` {
		t.Errorf("saved rule = %+v", rules[0])
	}
	if got := c.ex.wsRulesTable.Rows(); len(got) != 1 {
		t.Errorf("rule table has %d rows", len(got))
	}
	if c.proxy.Status().WSFrameRules != 1 {
		t.Error("status does not report the GUI rule")
	}

	// The GUI rule must survive the same config-set path as the CLI rules.
	cfg := c.proxy.Config()
	data, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var parsed localcapture.ProxyConfig
	if err := json.Unmarshal(data, &parsed); err != nil {
		t.Fatal(err)
	}
	if err := c.proxy.ApplyConfig(parsed); err != nil {
		t.Fatal(err)
	}
	if len(c.proxy.WSFrameRules()) != 1 {
		t.Error("config set lost the GUI rule")
	}

	c.ex.wsRulePick = 0
	c.deleteWSFrameRuleFromGUI()
	if len(c.proxy.WSFrameRules()) != 0 || c.ex.wsRulePick != -1 {
		t.Errorf("delete left %+v (pick %d)", c.proxy.WSFrameRules(), c.ex.wsRulePick)
	}
}
