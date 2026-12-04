package capture

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

// The client handshake is written by hand so the test controls the exact
// absolute-form proxy request (including Upgrade/Connection) instead of
// depending on a third-party dialer's proxy behaviour.
func TestWebSocketFramesAreCapturedAndForwarded(t *testing.T) {
	p, store := newLoopbackProxy(t)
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
	_ = conn.SetDeadline(time.Now().Add(6 * time.Second))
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
		t.Fatalf("read upgrade response: %v", err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade status = %s, want 101", resp.Status)
	}
	if !strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") {
		t.Errorf("Upgrade header was stripped: %+v", resp.Header)
	}

	frame := maskedTextFrame("hello proxyware")
	if _, err := conn.Write(frame); err != nil {
		t.Fatal(err)
	}
	got := readWSFrame(t, br)
	if got != "echo:hello proxyware" {
		t.Errorf("echo payload = %q", got)
	}
	_ = conn.Close()

	recs := waitForFrames(t, store, 2)
	var ws *Record
	for i := range recs {
		if recs[i].Proto == "WebSocket" {
			ws = &recs[i]
		}
	}
	if ws == nil {
		t.Fatalf("no WebSocket session recorded: %+v", recs)
	}
	if ws.Status != "101" || ws.Scheme != "ws" || ws.Path != "/ws" {
		t.Errorf("handshake metadata wrong: %+v", ws)
	}
	var clientText, serverText string
	for _, f := range ws.Frames {
		switch f.Direction {
		case "client":
			if f.Opcode == 1 {
				clientText = f.Payload
			}
		case "server":
			if f.Opcode == 1 {
				serverText = f.Payload
			}
		}
	}
	if clientText != "hello proxyware" {
		t.Errorf("client frame payload = %q (mask must be removed for display)", clientText)
	}
	if serverText != "echo:hello proxyware" {
		t.Errorf("server frame payload = %q", serverText)
	}
	if ws.RespSize <= 0 || ws.ReqSize <= 0 {
		t.Errorf("byte counters not updated: in=%d out=%d", ws.RespSize, ws.ReqSize)
	}
}

func maskedTextFrame(text string) []byte {
	payload := []byte(text)
	b := []byte{0x81, 0x80 | byte(len(payload))}
	mask := []byte{0x12, 0x34, 0x56, 0x78}
	b = append(b, mask...)
	for i := range payload {
		b = append(b, payload[i]^mask[i%4])
	}
	return b
}

func readWSFrame(t *testing.T, br *bufio.Reader) string {
	t.Helper()
	header := make([]byte, 2)
	if _, err := io.ReadFull(br, header); err != nil {
		t.Fatalf("read frame header: %v", err)
	}
	length := int(header[1] & 0x7f)
	switch length {
	case 126:
		b := make([]byte, 2)
		_, _ = io.ReadFull(br, b)
		length = int(binary.BigEndian.Uint16(b))
	case 127:
		b := make([]byte, 8)
		_, _ = io.ReadFull(br, b)
		length = int(binary.BigEndian.Uint64(b))
	}
	if header[1]&0x80 != 0 {
		mask := make([]byte, 4)
		_, _ = io.ReadFull(br, mask)
	}
	payload := make([]byte, length)
	if _, err := io.ReadFull(br, payload); err != nil {
		t.Fatalf("read frame payload: %v", err)
	}
	return string(payload)
}

func waitForFrames(t *testing.T, store *Store, want int) []Record {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		recs := store.Snapshot()
		for i := range recs {
			if len(recs[i].Frames) >= want {
				return recs
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("never captured %d frames: %+v", want, store.Snapshot())
	return nil
}
