package capture

import (
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// tunDevice is the platform-specific packet sink. The production
// implementations live in tun_device_<goos>.go; tests use an in-memory pair
// so the whole handshake can be exercised without touching the OS.
type tunDevice interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
	Name() string
}

type tunCounters struct {
	in, out, bytesIn, bytesOut, conns, dropped         atomic.Uint64
	udpIn, udpOut, udpDropped, dnsQueries, quicBlocked atomic.Uint64
}

func (c *tunCounters) snapshot() TUNStats {
	return TUNStats{
		PacketsIn: c.in.Load(), PacketsOut: c.out.Load(),
		BytesIn: c.bytesIn.Load(), BytesOut: c.bytesOut.Load(),
		Connections: c.conns.Load(), Dropped: c.dropped.Load(),
		UDPPacketsIn: c.udpIn.Load(), UDPPacketsOut: c.udpOut.Load(),
		UDPDropped: c.udpDropped.Load(), DNSQueries: c.dnsQueries.Load(),
		QUICBlocked: c.quicBlocked.Load(),
	}
}

// tunStack terminates TCP connections arriving on the TUN device and exposes
// them as a net.Listener. UDP is handled by an optional forwarder (DNS proxy
// plus 5-tuple NAT); IPv6, fragments and out-of-order segments remain out of
// scope: a virtual loopback interface has no packet loss, so the simple
// in-order TCP state machine is both sufficient and auditable.
type tunStack struct {
	dev    tunDevice
	mss    uint16
	window uint16

	mu      sync.Mutex
	conns   map[tunTuple]*tunConn
	accept  chan *tunConn
	closed  chan struct{}
	once    sync.Once
	writeMu sync.Mutex
	stats   tunCounters
	// onExit is set before readLoop starts, so an unexpected device read
	// failure can be reported to the status row instead of leaving it "运行中".
	onExit func(error)
	// inbound is evaluated once per SYN. It reads an immutable atomic
	// snapshot in the Proxy, so calling it while holding s.mu is safe.
	inbound func(src, dst [4]byte, sp, dp uint16) string
	// udp owns the DNS proxy and the UDP NAT. Nil means UDP is disabled and
	// every datagram on the device is counted as dropped.
	udp *tunUDPForwarder
}

func newTUNStack(dev tunDevice, mtu int) *tunStack {
	if mtu <= 0 {
		mtu = defaultTUNMTU
	}
	return &tunStack{
		dev:    dev,
		mss:    uint16(mtu - ipv4HeaderLen - tcpHeaderLen),
		window: 65535,
		conns:  make(map[tunTuple]*tunConn),
		accept: make(chan *tunConn, 64),
		closed: make(chan struct{}),
	}
}

func (s *tunStack) Addr() net.Addr { return tunAddr{} }

func (s *tunStack) Accept() (net.Conn, error) {
	select {
	case c := <-s.accept:
		return c, nil
	case <-s.closed:
		return nil, net.ErrClosed
	}
}

func (s *tunStack) Close() error {
	var err error
	s.once.Do(func() {
		close(s.closed)
		s.mu.Lock()
		for key, c := range s.conns {
			c.abortLocked()
			delete(s.conns, key)
		}
		s.mu.Unlock()
		if s.udp != nil {
			s.udp.Close()
		}
		err = s.dev.Close()
	})
	return err
}

func (s *tunStack) send(p tunPacket) {
	b := p.serialise()
	s.writeMu.Lock()
	n, err := s.dev.Write(b)
	s.writeMu.Unlock()
	if err != nil || n != len(b) {
		s.stats.dropped.Add(1)
		return
	}
	s.stats.out.Add(1)
	s.stats.bytesOut.Add(uint64(len(b)))
}

// sendUDP writes a complete IPv4/UDP datagram back into the device. DNS
// answers and NAT replies share the one write lock, so two goroutines can
// never interleave half-written packets.
func (s *tunStack) sendUDP(b []byte) {
	s.writeMu.Lock()
	n, err := s.dev.Write(b)
	s.writeMu.Unlock()
	if err != nil || n != len(b) {
		s.stats.udpDropped.Add(1)
		return
	}
	s.stats.out.Add(1)
	s.stats.bytesOut.Add(uint64(len(b)))
	s.stats.udpOut.Add(1)
}

// reply builds the reverse-direction packet for a connection and emits it.
// Callers hold s.mu, so seq/ack updates and the device write are one step.
func (s *tunStack) reply(c *tunConn, flags uint8, payload []byte) {
	p := tunPacket{
		src: c.tuple.dst, dst: c.tuple.src,
		sp: c.tuple.dp, dp: c.tuple.sp,
		seq: c.seq, ack: c.ack, flags: flags | tcpAck,
		window: s.window, payload: payload,
	}
	if flags&tcpSyn != 0 {
		p.mss = s.mss
		c.seq++
	}
	if len(payload) > 0 || flags&tcpFin != 0 {
		c.seq += uint32(len(payload))
		if flags&tcpFin != 0 {
			c.seq++
		}
	}
	s.send(p)
}

func (s *tunStack) readLoop() {
	buf := make([]byte, 65535)
	var readErr error
	for {
		n, err := s.dev.Read(buf)
		if err != nil {
			readErr = err
			break
		}
		if n == 0 {
			continue
		}
		s.stats.in.Add(1)
		s.stats.bytesIn.Add(uint64(n))
		pkt, ok := parseIPv4TCP(buf[:n])
		if ok {
			s.handlePacket(pkt)
			continue
		}
		if udp, ok := parseIPv4UDP(buf[:n]); ok && s.udp != nil {
			s.udp.handle(udp)
			continue
		}
		s.stats.dropped.Add(1)
	}
	select {
	case <-s.closed:
		return // deliberate shutdown
	default:
	}
	if s.onExit != nil {
		if readErr == nil {
			readErr = io.EOF
		}
		s.onExit(readErr)
	}
}

func (s *tunStack) handlePacket(p tunPacket) {
	s.mu.Lock()
	defer s.mu.Unlock()
	select {
	case <-s.closed:
		return
	default:
	}
	key := p.tuple()
	c := s.conns[key]
	if c == nil {
		if p.flags&tcpSyn == 0 || p.flags&tcpAck != 0 {
			s.stats.dropped.Add(1)
			return
		}
		action := ""
		if s.inbound != nil {
			action = s.inbound(p.src, p.dst, p.sp, p.dp)
		}
		if action == TUNRuleBlock {
			// Reply with RST instead of silently dropping: the client gets
			// "connection refused" rather than waiting for a TCP timeout.
			s.send(tunPacket{
				src: p.dst, dst: p.src, sp: p.dp, dp: p.sp,
				seq: 0, ack: p.seq + 1, flags: tcpRst | tcpAck, window: s.window,
			})
			s.stats.dropped.Add(1)
			return
		}
		c = newTUNConn(s, key, p.seq+1, p.mss)
		c.direct = action == TUNRuleDirect
		s.conns[key] = c
		s.stats.conns.Add(1)
		// SYN -> SYN|ACK. The connection is only Accept()ed after the final
		// ACK, so an http.Server never sees a half-open socket.
		s.reply(c, tcpSyn, nil)
		return
	}
	if p.flags&tcpRst != 0 {
		c.abortLocked()
		delete(s.conns, key)
		return
	}
	if c.state == tunSynReceived {
		if p.flags&tcpSyn != 0 && p.flags&tcpAck == 0 {
			// A SYN retransmission means our SYN-ACK was lost. Re-send the
			// same segment instead of advancing the sequence number again.
			s.send(tunPacket{
				src: c.tuple.dst, dst: c.tuple.src,
				sp: c.tuple.dp, dp: c.tuple.sp,
				seq: c.seq - 1, ack: c.ack, flags: tcpSyn | tcpAck,
				window: s.window, mss: s.mss,
			})
			return
		}
		if p.flags&tcpAck == 0 || p.ack != c.seq {
			return
		}
		c.state = tunEstablished
		if len(p.payload) > 0 {
			c.ack += uint32(len(p.payload))
			c.deliver(p.payload)
			s.reply(c, 0, nil)
		}
		select {
		case s.accept <- c:
		default:
			c.abortLocked()
			delete(s.conns, key)
			s.stats.dropped.Add(1)
		}
		return
	}
	if c.state != tunEstablished {
		return
	}
	// A retransmission or an out-of-order segment gets a duplicate ACK; the
	// peer then resends from c.ack. There is no loss on a TUN device, so this
	// is a correctness guard rather than a full congestion-control path.
	if p.seq != c.ack {
		s.reply(c, 0, nil)
		return
	}
	if len(p.payload) > 0 {
		c.ack += uint32(len(p.payload))
		c.deliver(p.payload)
	}
	if p.flags&tcpFin != 0 {
		c.ack++
		c.peerClosed = true
		s.reply(c, 0, nil)
		c.closeRead()
		return
	}
	if len(p.payload) > 0 {
		s.reply(c, 0, nil)
	}
}

const (
	tunSynReceived = iota
	tunEstablished
	tunClosed
)

// tunConn is the net.Conn handed to the capture pipeline. Reads consume the
// payload queue filled by handlePacket; writes are segmented to the MSS and
// emitted as IPv4/TCP packets in the reverse direction.
type tunConn struct {
	stack *tunStack
	tuple tunTuple
	mss   uint16

	state      int // guarded by stack.mu
	seq, ack   uint32
	peerClosed bool
	// direct is set before the connection is queued on accept; the channel
	// send establishes happens-before, so the reader needs no lock.
	direct bool

	readMu  sync.Mutex
	pending []byte
	in      chan []byte
	readEOF chan struct{}
	eofOnce sync.Once
	done    chan struct{}
	once    sync.Once

	writeMu sync.Mutex
	readDL  atomic.Value // time.Time
	writeDL atomic.Value // time.Time
}

func newTUNConn(s *tunStack, key tunTuple, ack uint32, peerMSS uint16) *tunConn {
	mss := s.mss
	if peerMSS > 0 && peerMSS < mss {
		mss = peerMSS
	}
	c := &tunConn{
		stack: s, tuple: key, mss: mss,
		state: tunSynReceived, ack: ack,
		seq: 0x4b43534e, // arbitrary initial sequence number
		in:  make(chan []byte, 64), readEOF: make(chan struct{}), done: make(chan struct{}),
	}
	c.readDL.Store(time.Time{})
	c.writeDL.Store(time.Time{})
	return c
}

func (c *tunConn) deliver(b []byte) {
	select {
	case c.in <- append([]byte(nil), b...):
	case <-c.done:
	default:
		c.stack.stats.dropped.Add(1)
	}
}

func (c *tunConn) closeRead() { c.eofOnce.Do(func() { close(c.readEOF) }) }

// abortLocked drops the connection without emitting a FIN. The caller holds
// stack.mu (all packet-path callers do), so this must not take that lock again.
func (c *tunConn) abortLocked() {
	c.once.Do(func() {
		close(c.done)
		c.closeRead()
		c.state = tunClosed
	})
}

// Close emits a FIN when the capture pipeline is done with an established
// connection, then removes it from the stack's tuple table.
func (c *tunConn) Close() error {
	c.once.Do(func() {
		close(c.done)
		c.closeRead()
		c.stack.mu.Lock()
		if c.state == tunEstablished {
			c.state = tunClosed
			c.stack.reply(c, tcpFin, nil)
		} else {
			c.state = tunClosed
		}
		delete(c.stack.conns, c.tuple)
		c.stack.mu.Unlock()
	})
	return nil
}

func (c *tunConn) Read(b []byte) (int, error) {
	if len(b) == 0 {
		return 0, nil
	}
	for {
		c.readMu.Lock()
		if len(c.pending) > 0 {
			n := copy(b, c.pending)
			c.pending = c.pending[n:]
			c.readMu.Unlock()
			return n, nil
		}
		c.readMu.Unlock()
		dl, _ := c.readDL.Load().(time.Time)
		var timer <-chan time.Time
		if !dl.IsZero() {
			left := time.Until(dl)
			if left <= 0 {
				return 0, tunTimeout{}
			}
			ch := time.NewTimer(left)
			timer = ch.C
			defer ch.Stop()
		}
		select {
		case data := <-c.in:
			c.readMu.Lock()
			c.pending = append(c.pending, data...)
			c.readMu.Unlock()
		case <-c.readEOF:
			if !c.hasPending() {
				return 0, io.EOF
			}
		case <-c.done:
			return 0, net.ErrClosed
		case <-timer:
			return 0, tunTimeout{}
		}
	}
}

func (c *tunConn) hasPending() bool {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	return len(c.pending) > 0 || len(c.in) > 0
}

func (c *tunConn) writeDeadlineExceeded() error {
	if dl, _ := c.writeDL.Load().(time.Time); !dl.IsZero() && !time.Now().Before(dl) {
		return tunTimeout{}
	}
	return nil
}

func (c *tunConn) Write(b []byte) (int, error) {
	if err := c.writeDeadlineExceeded(); err != nil {
		return 0, err
	}
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	total := 0
	for len(b) > 0 {
		// A deadline set while earlier segments are in flight applies to the
		// rest of this write too; checking only once at entry silently lets
		// net/http write past its own timeout.
		if err := c.writeDeadlineExceeded(); err != nil {
			return total, err
		}
		n := len(b)
		if uint32(n) > uint32(c.mss) {
			n = int(c.mss)
		}
		select {
		case <-c.done:
			return total, net.ErrClosed
		default:
		}
		c.stack.mu.Lock()
		if c.state != tunEstablished {
			c.stack.mu.Unlock()
			return total, net.ErrClosed
		}
		c.stack.reply(c, tcpPsh, b[:n])
		c.stack.mu.Unlock()
		b = b[n:]
		total += n
	}
	return total, nil
}

// IsDirect reports an inbound "direct" rule hit: the bytes must be relayed
// untouched instead of being decrypted or rewritten by the exchange pipeline.
func (c *tunConn) IsDirect() bool { return c.direct }

func (c *tunConn) LocalAddr() net.Addr {
	return tunAddr{ip: c.tuple.dst, port: c.tuple.dp}
}

func (c *tunConn) RemoteAddr() net.Addr {
	return tunAddr{ip: c.tuple.src, port: c.tuple.sp}
}

func (c *tunConn) SetDeadline(t time.Time) error {
	c.readDL.Store(t)
	c.writeDL.Store(t)
	return nil
}
func (c *tunConn) SetReadDeadline(t time.Time) error  { c.readDL.Store(t); return nil }
func (c *tunConn) SetWriteDeadline(t time.Time) error { c.writeDL.Store(t); return nil }

// tunTimeout satisfies net.Error so http.Server treats a deadline as a
// temporary condition instead of logging it as a broken connection.
type tunTimeout struct{}

func (tunTimeout) Error() string   { return "TUN 连接超时" }
func (tunTimeout) Timeout() bool   { return true }
func (tunTimeout) Temporary() bool { return true }

var _ net.Conn = (*tunConn)(nil)
var _ net.Listener = (*tunStack)(nil)
