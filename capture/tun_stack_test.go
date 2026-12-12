package capture

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// memTUN is the kernel side of a virtual interface: toStack are packets the
// OS would deliver to our process, fromStack are packets we write back. The
// handshake is exercised with real IPv4/TCP bytes and real checksums, so the
// loopback test cannot pass on a codec bug.
type memTUN struct {
	toStack   chan []byte
	fromStack chan []byte
	done      chan struct{}
	once      sync.Once
}

func newMemTUN() *memTUN {
	return &memTUN{
		toStack: make(chan []byte, 256), fromStack: make(chan []byte, 256),
		done: make(chan struct{}),
	}
}

func (d *memTUN) Name() string { return "mem0" }
func (d *memTUN) Close() error {
	d.once.Do(func() { close(d.done) })
	return nil
}
func (d *memTUN) Read(b []byte) (int, error) {
	select {
	case p := <-d.toStack:
		return copy(b, p), nil
	case <-d.done:
		return 0, io.EOF
	}
}
func (d *memTUN) Write(b []byte) (int, error) {
	select {
	case d.fromStack <- append([]byte(nil), b...):
		return len(b), nil
	case <-d.done:
		return 0, io.ErrClosedPipe
	}
}

func clientPacket(seq, ack uint32, flags uint8, payload []byte) []byte {
	return tunPacket{
		src: [4]byte{10, 0, 0, 2}, dst: [4]byte{198, 18, 0, 1},
		sp: 51234, dp: 80, seq: seq, ack: ack, flags: flags,
		window: 65535, mss: 1460, payload: payload,
	}.serialise()
}

func readPacket(t *testing.T, d *memTUN) tunPacket {
	t.Helper()
	select {
	case b := <-d.fromStack:
		p, ok := parseIPv4TCP(b)
		if !ok {
			t.Fatal("stack emitted an invalid IPv4/TCP packet")
		}
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a TUN packet")
		return tunPacket{}
	}
}

func collectPacket(t *testing.T, d *memTUN, want string) tunPacket {
	t.Helper()
	deadline := time.After(3 * time.Second)
	for {
		select {
		case b := <-d.fromStack:
			p, ok := parseIPv4TCP(b)
			if !ok {
				t.Fatal("stack emitted an invalid IPv4/TCP packet")
			}
			if strings.Contains(string(p.payload), want) {
				return p
			}
		case <-deadline:
			t.Fatalf("no TUN packet containing %q", want)
			return tunPacket{}
		}
	}
}

func tunHandshake(t *testing.T, d *memTUN, s *tunStack) (net.Conn, uint32) {
	t.Helper()
	d.toStack <- clientPacket(1000, 0, tcpSyn, nil)
	synack := readPacket(t, d)
	if synack.flags != tcpSyn|tcpAck || synack.ack != 1001 || synack.mss == 0 {
		t.Fatalf("bad SYN-ACK: %+v", synack)
	}
	d.toStack <- clientPacket(1001, synack.seq+1, tcpAck, nil)
	conn, err := s.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return conn, synack.seq + 1
}

func TestTUNStackHandshakeAndTransparentHTTPReachTheExchangePipeline(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "tun-origin:%s:%s", r.Method, r.URL.Path)
	}))
	defer origin.Close()
	authority := strings.TrimPrefix(origin.URL, "http://")

	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	go stack.readLoop()
	defer stack.Close()

	conn, serverSeq := tunHandshake(t, dev, stack)
	go p.serveTUNConn(conn)

	req := "GET /tun-path HTTP/1.1\r\nHost: " + authority + "\r\nConnection: close\r\n\r\n"
	dev.toStack <- clientPacket(1001, serverSeq, tcpPsh|tcpAck, []byte(req))
	resp := collectPacket(t, dev, "tun-origin:GET:/tun-path")
	if resp.ack != 1001+uint32(len(req)) {
		t.Errorf("response ack = %d, want %d", resp.ack, 1001+len(req))
	}
	if !strings.Contains(string(resp.payload), "HTTP/1.1 200 OK") {
		t.Errorf("response is not HTTP/1.1: %q", resp.payload)
	}
	if resp.src != [4]byte{198, 18, 0, 1} || resp.dst != [4]byte{10, 0, 0, 2} {
		t.Errorf("response direction is wrong: %+v", resp)
	}

	var rec Record
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := store.Snapshot()
		if len(snap) > 0 {
			rec = snap[0]
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if rec.ID == 0 {
		t.Fatal("TUN request produced no captured session")
	}
	if rec.Source != "tun" || rec.URL != "http://"+authority+"/tun-path" || rec.Status != "200" {
		t.Errorf("session = %+v", rec)
	}
	if rec.RespBody == "" || !strings.Contains(rec.RespBody, "tun-origin") {
		t.Errorf("response body was not captured: %q", rec.RespBody)
	}
	st := stack.stats.snapshot()
	if st.Connections != 1 || st.PacketsIn < 3 || st.PacketsOut < 3 {
		t.Errorf("counters = %+v", st)
	}
}

func TestTUNStackFinRstAndListenerCloseAreClean(t *testing.T) {
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	go stack.readLoop()
	conn, serverSeq := tunHandshake(t, dev, stack)

	dev.toStack <- clientPacket(1001, serverSeq, tcpPsh|tcpAck, []byte("ping"))
	ack := readPacket(t, dev)
	if ack.flags != tcpAck || ack.ack != 1005 {
		t.Errorf("data ack = %+v", ack)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(io.LimitReader(&tunConnReader{conn}, 4), buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Errorf("payload = %q", buf)
	}
	dev.toStack <- clientPacket(1005, serverSeq, tcpFin|tcpAck, nil)
	finAck := readPacket(t, dev)
	if finAck.ack != 1006 {
		t.Errorf("FIN ack = %d, want 1006", finAck.ack)
	}
	if err := conn.SetReadDeadline(time.Now().Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Read(make([]byte, 1)); err != io.EOF {
		t.Errorf("read after FIN = %v, want EOF", err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if err := stack.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := stack.Accept(); err != net.ErrClosed {
		t.Errorf("Accept after close = %v, want net.ErrClosed", err)
	}
	// A reset packet for a closed tuple must be ignored, not create a conn.
	dev.toStack <- clientPacket(2000, 0, tcpRst, nil)
	time.Sleep(10 * time.Millisecond)
	if got := stack.stats.snapshot().Connections; got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
}

// tunConnReader keeps io.ReadFull happy on a net.Conn without importing a
// second buffering layer into the assertion.
type tunConnReader struct{ c net.Conn }

func (r *tunConnReader) Read(b []byte) (int, error) { return r.c.Read(b) }

func TestTUNStackResendsSynAckOnSynRetransmit(t *testing.T) {
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	go stack.readLoop()
	defer stack.Close()
	dev.toStack <- clientPacket(1000, 0, tcpSyn, nil)
	first := readPacket(t, dev)
	dev.toStack <- clientPacket(1000, 0, tcpSyn, nil)
	second := readPacket(t, dev)
	if second.seq != first.seq || second.ack != first.ack || second.flags != tcpSyn|tcpAck {
		t.Errorf("SYN-ACK retransmit drifted: %+v vs %+v", second, first)
	}
	dev.toStack <- clientPacket(1001, first.seq+1, tcpAck, nil)
	conn, err := stack.Accept()
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if got := stack.stats.snapshot().Connections; got != 1 {
		t.Errorf("connections = %d, want 1", got)
	}
}

func TestTUNStackRejectsNonSynFirstPacketAndBadChecksum(t *testing.T) {
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	go stack.readLoop()
	defer stack.Close()
	dev.toStack <- clientPacket(10, 0, tcpAck, nil)
	dev.toStack <- clientPacket(10, 0, tcpPsh|tcpAck, []byte("junk"))
	bad := clientPacket(10, 0, tcpSyn, nil)
	bad[len(bad)-1] ^= 0xff
	dev.toStack <- bad
	time.Sleep(20 * time.Millisecond)
	st := stack.stats.snapshot()
	if st.Connections != 0 || st.Dropped < 3 {
		t.Errorf("bad packets were accepted: %+v", st)
	}
}

func TestTUNStackSegmentsLargeWritesToMSS(t *testing.T) {
	dev := newMemTUN()
	stack := newTUNStack(dev, 1400) // MSS = 1360
	go stack.readLoop()
	defer stack.Close()
	conn, _ := tunHandshake(t, dev, stack)
	payload := strings.Repeat("x", 3000)
	n, err := conn.Write([]byte(payload))
	if err != nil || n != len(payload) {
		t.Fatalf("Write = %d, %v", n, err)
	}
	var packets []tunPacket
	for len(packets) < 3 {
		packets = append(packets, readPacket(t, dev))
	}
	for i, p := range packets {
		if len(p.payload) > 1360 {
			t.Errorf("packet %d payload = %d > MSS", i, len(p.payload))
		}
	}
	if packets[0].seq+uint32(len(packets[0].payload)) != packets[1].seq {
		t.Error("segment sequence numbers are not contiguous")
	}
}

// Non-HTTP traffic must not be dropped or silently hidden: relayTUN honours
// the upstream dial path and records the tunnel using the same status
// convention as a CONNECT tunnel.
func TestTUNRelayForwardsNonHTTPBytesAndRecordsTheTunnel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		buf := make([]byte, 5)
		_, _ = io.ReadFull(c, buf)
		_, _ = c.Write([]byte("pong!"))
	}()
	port := uint16(ln.Addr().(*net.TCPAddr).Port)
	client := func(seq, ack uint32, flags uint8, payload []byte) []byte {
		return tunPacket{
			src: [4]byte{10, 0, 0, 2}, dst: [4]byte{127, 0, 0, 1},
			sp: 51234, dp: port, seq: seq, ack: ack, flags: flags,
			window: 65535, mss: 1460, payload: payload,
		}.serialise()
	}
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	go stack.readLoop()
	defer stack.Close()
	dev.toStack <- client(1000, 0, tcpSyn, nil)
	synack := readPacket(t, dev)
	dev.toStack <- client(1001, synack.seq+1, tcpAck, nil)
	conn, err := stack.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go p.serveTUNConn(conn)
	dev.toStack <- client(1001, synack.seq+1, tcpPsh|tcpAck, []byte("ping!"))
	resp := collectPacket(t, dev, "pong!")
	if resp.ack != 1006 {
		t.Errorf("relay response ack = %d, want 1006", resp.ack)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := store.Snapshot()
		if len(snap) > 0 && snap[0].Status == "TUNNEL" {
			if snap[0].Source != "tun" || !snap[0].Tunnel || snap[0].Method != "TUN" {
				t.Errorf("relay session = %+v", snap[0])
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("relay produced no TUNNEL session")
}
