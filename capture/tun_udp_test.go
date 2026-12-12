package capture

import (
	"encoding/binary"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

func udpPacketTo(src, dst [4]byte, sp, dp uint16, payload []byte) []byte {
	// reply() builds the reverse of its argument, so feed it the mirror tuple.
	return tunUDPPacket{src: dst, dst: src, sp: dp, dp: sp}.reply(payload)
}

func readUDPReply(t *testing.T, dev *memTUN) tunUDPPacket {
	t.Helper()
	select {
	case b := <-dev.fromStack:
		p, ok := parseIPv4UDP(b)
		if !ok {
			t.Fatal("stack emitted an invalid IPv4/UDP packet")
		}
		return p
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for a UDP reply packet")
		return tunUDPPacket{}
	}
}

func TestTUNUDPCodecRoundTripAndChecksums(t *testing.T) {
	src := [4]byte{10, 0, 0, 2}
	dst := [4]byte{198, 18, 0, 1}
	b := udpPacketTo(src, dst, 51234, 53, []byte("dns-query"))
	p, ok := parseIPv4UDP(b)
	if !ok {
		t.Fatal("valid IPv4/UDP packet with a checksum was rejected")
	}
	if p.src != src || p.dst != dst || p.sp != 51234 || p.dp != 53 || string(p.payload) != "dns-query" {
		t.Fatalf("parsed packet = %+v", p)
	}
	reply := p.reply([]byte("dns-answer"))
	back, ok := parseIPv4UDP(reply)
	if !ok || string(back.payload) != "dns-answer" || back.src != dst || back.dst != src || back.sp != 53 {
		t.Fatalf("reply round trip failed: %+v ok=%v", back, ok)
	}
	// Corrupting one payload byte must fail the pseudo-header checksum.
	corrupt := append([]byte(nil), b...)
	corrupt[len(corrupt)-1] ^= 0xff
	if _, ok := parseIPv4UDP(corrupt); ok {
		t.Error("corrupted UDP checksum was accepted")
	}
	if _, ok := parseIPv4UDP(clientPacket(1, 0, tcpSyn, nil)); ok {
		t.Error("a TCP packet was parsed as UDP")
	}
}

func dnsQuery(name string, qtype uint16) []byte {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[0:2], 0x1234)
	b[2], b[3] = 0x01, 0x00
	binary.BigEndian.PutUint16(b[4:6], 1)
	for _, label := range strings.Split(name, ".") {
		b = append(b, byte(len(label)))
		b = append(b, []byte(label)...)
	}
	b = append(b, 0)
	q := make([]byte, 4)
	binary.BigEndian.PutUint16(q[0:2], qtype)
	binary.BigEndian.PutUint16(q[2:4], 1)
	return append(b, q...)
}

func TestDNSQuestionAndAReply(t *testing.T) {
	q, ok := parseDNSQuestion(dnsQuery("api.example.com", 1))
	if !ok || q.name != "api.example.com" || q.qtype != 1 || q.id != 0x1234 {
		t.Fatalf("parsed question = %+v ok=%v", q, ok)
	}
	answer := dnsAReply(q, [][4]byte{{192, 0, 2, 7}})
	if len(answer) < 12 {
		t.Fatal("empty DNS answer")
	}
	if binary.BigEndian.Uint16(answer[0:2]) != q.id || answer[2]&0x80 == 0 {
		t.Error("answer ID / response bit wrong")
	}
	if binary.BigEndian.Uint16(answer[6:8]) != 1 {
		t.Errorf("answer count = %d", binary.BigEndian.Uint16(answer[6:8]))
	}
	if !strings.Contains(string(answer), "api") {
		t.Error("question section was not echoed")
	}
	if got := answer[len(answer)-4:]; net.IP(got).String() != "192.0.2.7" {
		t.Errorf("A record = %v", got)
	}
	empty := dnsAReply(q, nil)
	if binary.BigEndian.Uint16(empty[6:8]) != 0 {
		t.Error("empty answer is not NOERROR with zero records")
	}
	if _, ok := parseDNSQuestion([]byte("short")); ok {
		t.Error("truncated query accepted")
	}
}

func TestTUNUDPAAAAReplyAndQUICBlock(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	gw := [4]byte{198, 18, 0, 1}
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{
		Enabled: true, DNS: true, Forward: true, BlockQUIC: true,
	}, gw)
	stack.udp = f

	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: gw, sp: 51000, dp: 53,
		payload: dnsQuery("api.example.com", 28),
	})
	reply := readUDPReply(t, dev)
	if len(reply.payload) < 12 || binary.BigEndian.Uint16(reply.payload[6:8]) != 0 {
		t.Errorf("AAAA answer is not empty NOERROR: %v", reply.payload)
	}
	if stack.stats.dnsQueries.Load() != 1 || stack.stats.udpOut.Load() != 1 {
		t.Errorf("DNS counters wrong: %+v", stack.stats.snapshot())
	}

	before := stack.stats.snapshot()
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: [4]byte{203, 0, 113, 9},
		sp: 51001, dp: 443, payload: []byte("quic"),
	})
	after := stack.stats.snapshot()
	if after.QUICBlocked != before.QUICBlocked+1 || after.UDPDropped != before.UDPDropped+1 {
		t.Errorf("QUIC block counters wrong: %+v -> %+v", before, after)
	}
	if len(dev.fromStack) != 0 {
		t.Error("blocked QUIC produced a reply packet")
	}
}

func TestTUNUDPForwarderRelaysRealDatagrams(t *testing.T) {
	// A loopback UDP echo server is the physical "origin" for this test. The
	// forwarder dials it through the guarded exit and writes the reply back
	// into the virtual device.
	echo, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer echo.Close()
	go func() {
		buf := make([]byte, 1024)
		for {
			n, addr, err := echo.ReadFromUDP(buf)
			if err != nil {
				return
			}
			_, _ = echo.WriteToUDP(append([]byte("echo:"), buf[:n]...), addr)
		}
	}()
	port := uint16(echo.LocalAddr().(*net.UDPAddr).Port)

	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{Enabled: true, Forward: true}, [4]byte{})
	stack.udp = f
	f.handle(tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: [4]byte{127, 0, 0, 1},
		sp: 52000, dp: port, payload: []byte("ping"),
	})
	reply := readUDPReply(t, dev)
	if string(reply.payload) != "echo:ping" || reply.dp != 52000 || reply.sp != port {
		t.Fatalf("NAT reply = %+v payload=%q", reply, reply.payload)
	}
	st := stack.stats.snapshot()
	if st.UDPPacketsIn != 1 || st.UDPPacketsOut != 1 {
		t.Errorf("UDP counters wrong: %+v", st)
	}
	f.Close()
}

// Concurrent datagrams for one 5-tuple must converge on a single socket. A
// dial that finishes after another goroutine installed the flow would leak an
// untracked socket if the second check after dialing were missing.
func TestTUNUDPForwarderConcurrentTupleSharesOneFlow(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	defer stack.Close()
	f := newTUNUDPForwarder(p, stack, TUNUDPConfig{Enabled: true, Forward: true}, [4]byte{})
	defer f.Close()
	pkt := tunUDPPacket{
		src: [4]byte{10, 0, 0, 2}, dst: [4]byte{127, 0, 0, 1},
		sp: 52000, dp: 5353, payload: []byte("ping"),
	}
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			f.forward(pkt)
		}()
	}
	wg.Wait()
	f.mu.Lock()
	n := len(f.flows)
	f.mu.Unlock()
	if n != 1 {
		t.Errorf("concurrent packets for one tuple created %d flows, want 1", n)
	}
}

// The readLoop dispatch is the wiring between the codec and the forwarder:
// a real IPv4/UDP packet on the device must reach it, not the TCP drop counter.
func TestTUNReadLoopDispatchesUDPToForwarder(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	gw := [4]byte{198, 18, 0, 1}
	stack.udp = newTUNUDPForwarder(p, stack,
		TUNUDPConfig{Enabled: true, DNS: true}, gw)
	go stack.readLoop()
	defer stack.Close()

	dev.toStack <- udpPacketTo([4]byte{10, 0, 0, 2}, gw, 53000, 53,
		dnsQuery("www.example.com", 28))
	reply := readUDPReply(t, dev)
	if reply.dp != 53000 || binary.BigEndian.Uint16(reply.payload[6:8]) != 0 {
		t.Fatalf("readLoop did not dispatch to the DNS proxy: %+v", reply)
	}
	if stack.stats.dropped.Load() != 0 {
		t.Errorf("UDP packet was counted as a TCP drop: %+v", stack.stats.snapshot())
	}
}

func TestTUNUDPConfigValidationAndGuide(t *testing.T) {
	for _, bad := range []TUNUDPConfig{
		{Enabled: true, DNS: true, Resolvers: []string{"not-an-ip"}},
		{Resolvers: []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"}},
	} {
		if err := bad.Validate(); err == nil {
			t.Errorf("accepted invalid UDP config %+v", bad)
		}
	}
	cfg := DefaultTUNConfig()
	cfg.UDP = &TUNUDPConfig{Enabled: true, DNS: true, Forward: true, BlockQUIC: true,
		Resolvers: []string{"192.0.2.53"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	n := cfg.Normalised()
	if n.UDP == nil || !n.UDP.DNS || n.UDP.Resolvers[0] != "192.0.2.53" {
		t.Fatalf("normalised UDP config = %+v", n.UDP)
	}
	guide := TUNGuide(cfg)
	for _, want := range []string{"UDP：DNS 代理 开启", "QUIC 阻断", "192.0.2.53", "AAAA 一律回空", "提供 DNS 代理"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide missing %q:\n%s", want, guide)
		}
	}
	// Claiming no DNS service while the virtual gateway answers UDP/53 would
	// send the operator chasing a resolver that does not exist.
	if strings.Contains(guide, "本程序不提供 DNS 服务") {
		t.Errorf("guide contradicts the enabled DNS proxy:\n%s", guide)
	}
	def := TUNGuide(DefaultTUNConfig())
	if !strings.Contains(def, "UDP：未启用") {
		t.Error("default guide does not say UDP is off")
	}
	if !strings.Contains(def, "本程序不提供 DNS 服务") {
		t.Error("default guide should say no DNS service is provided")
	}
}
