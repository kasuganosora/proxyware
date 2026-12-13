package capture

import (
	"bytes"
	"encoding/binary"
	"net"
	"testing"
)

// A malformed DNS packet sent to the virtual gateway must obey the Forward
// switch. Forwarding it unconditionally would open an egress socket even when
// datagram forwarding is explicitly disabled.
func TestTUNUDPMalformedDNSRespectsForwardSwitch(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	gw := [4]byte{198, 18, 0, 1}
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{Enabled: true, DNS: true}, gw)
	defer f.Close()
	stack.udp = f

	bad := make([]byte, 20) // QDCOUNT=0, so parseDNSQuestion rejects it
	binary.BigEndian.PutUint16(bad[0:2], 0x1234)
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: gw, sp: 53000, dp: 53, payload: bad,
	})
	f.mu.Lock()
	flows := len(f.flows)
	f.mu.Unlock()
	if flows != 0 {
		t.Errorf("malformed DNS opened %d egress flows with Forward disabled", flows)
	}
	if got := stack.stats.udpDropped.Load(); got != 1 {
		t.Errorf("malformed DNS dropped counter = %d, want 1", got)
	}
}

// DNS labels may contain a zero byte. The reply's question section must be
// the parsed question verbatim, not a slice cut at the first zero byte.
func TestDNSReplyKeepsQuestionWithEmbeddedZeroLabel(t *testing.T) {
	name := []byte{3, 'a', 0x00, 'b', 0} // one label "a\x00b" + terminator
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], 0x4321)
	q[2], q[3] = 0x01, 0x00
	binary.BigEndian.PutUint16(q[4:6], 1)
	q = append(q, name...)
	q = append(q, 0, 1, 0, 1) // QTYPE A, QCLASS IN

	parsed, ok := parseDNSQuestion(q)
	if !ok || parsed.qtype != 1 {
		t.Fatalf("valid question with a zero byte in a label was rejected: %+v", parsed)
	}
	wantQuestion := append(append([]byte(nil), name...), 0, 1, 0, 1)
	answer := dnsAReply(parsed, [][4]byte{{192, 0, 2, 7}})
	if len(answer) < 12+len(wantQuestion) ||
		!bytes.Equal(answer[12:12+len(wantQuestion)], wantQuestion) {
		t.Fatalf("question section = %v, want %v", answer[12:], wantQuestion)
	}
	if got := answer[len(answer)-4:]; !bytes.Equal(got, []byte{192, 0, 2, 7}) {
		t.Errorf("A record = %v", got)
	}
}

// dnsResponder is a loopback UDP server standing in for a resolver on the
// physical egress. mutate decides what it sends back for each query.
func dnsResponder(t *testing.T, mutate func([]byte) []byte) (*net.UDPConn, string) {
	t.Helper()
	srv, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := srv.ReadFromUDP(buf)
			if err != nil {
				return
			}
			answer := mutate(append([]byte(nil), buf[:n]...))
			if answer != nil {
				_, _ = srv.WriteToUDP(answer, addr)
			}
		}
	}()
	t.Cleanup(func() { _ = srv.Close() })
	return srv, srv.LocalAddr().String()
}

func TestDNSProxyRejectsMismatchedResolverAnswer(t *testing.T) {
	_, resolver := dnsResponder(t, func(q []byte) []byte {
		if len(q) < 12 {
			return nil
		}
		reply := append([]byte(nil), q...)
		binary.BigEndian.PutUint16(reply[0:2], ^binary.BigEndian.Uint16(q[0:2]))
		reply[2] |= 0x80
		return reply
	})
	q, ok := parseDNSQuestion(dnsQuery("api.example.com", 65)) // HTTPS record
	if !ok {
		t.Fatal("could not parse the HTTPS query")
	}
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	gw := [4]byte{198, 18, 0, 1}
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{
		Enabled: true, DNS: true, Resolvers: []string{resolver},
	}, gw)
	defer f.Close()
	stack.udp = f
	if _, err := f.queryResolver(resolver, q); err == nil {
		t.Error("a resolver answer with a different ID was accepted")
	}
	// With every resolver rejected even a non-A query must get an empty
	// NOERROR instead of leaving the client to wait for a UDP timeout.
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: gw, sp: 53100, dp: 53, payload: q.raw,
	})
	reply := readUDPReply(t, dev)
	if len(reply.payload) < 12 {
		t.Fatalf("empty NOERROR missing: %v", reply.payload)
	}
	if binary.BigEndian.Uint16(reply.payload[0:2]) != q.id || reply.payload[2]&0x80 == 0 {
		t.Errorf("fallback reply ID / response bit wrong: %v", reply.payload[:12])
	}
	if binary.BigEndian.Uint16(reply.payload[6:8]) != 0 {
		t.Errorf("fallback reply is not an empty NOERROR: %v", reply.payload)
	}
}

func TestDNSProxyAcceptsMatchingResolverAnswer(t *testing.T) {
	_, resolver := dnsResponder(t, func(q []byte) []byte {
		if len(q) < 12 {
			return nil
		}
		reply := append([]byte(nil), q...)
		reply[2] |= 0x80
		binary.BigEndian.PutUint16(reply[6:8], 1)
		return append(reply, 0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9)
	})
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	gw := [4]byte{198, 18, 0, 1}
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{
		Enabled: true, DNS: true, Resolvers: []string{resolver},
	}, gw)
	defer f.Close()
	stack.udp = f
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: gw, sp: 53200, dp: 53,
		payload: dnsQuery("api.example.com", 1),
	})
	reply := readUDPReply(t, dev)
	if !bytes.HasSuffix(reply.payload, []byte{192, 0, 2, 9}) {
		t.Errorf("resolver's A record did not reach the client: %v", reply.payload)
	}
	if stack.stats.dnsQueries.Load() != 1 {
		t.Errorf("DNS query counter = %d, want 1", stack.stats.dnsQueries.Load())
	}
}

// A burst of queries on the virtual interface must not spawn unbounded
// goroutines; once every DNS slot is taken the extra datagram is dropped
// instead of silently queuing more work.
func TestTUNUDPDNSConcurrencyIsBounded(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	stack := newTUNStack(newMemTUN(), 1500)
	defer stack.Close()
	gw := [4]byte{198, 18, 0, 1}
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{Enabled: true, DNS: true}, gw)
	defer f.Close()
	for i := 0; i < cap(f.dnsSlots); i++ {
		f.dnsSlots <- struct{}{}
	}
	before := stack.stats.snapshot()
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: gw, sp: 53300, dp: 53,
		payload: dnsQuery("api.example.com", 1),
	})
	after := stack.stats.snapshot()
	if after.DNSQueries != before.DNSQueries {
		t.Errorf("DNS query counted while all slots were taken: %+v -> %+v", before, after)
	}
	if after.UDPDropped != before.UDPDropped+1 {
		t.Errorf("over-limit DNS query was not counted as dropped: %+v -> %+v", before, after)
	}
}
