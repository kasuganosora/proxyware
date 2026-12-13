package capture

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TUNUDPConfig controls the UDP half of the userspace stack. Nil (or a
// disabled config) keeps the previous behaviour: UDP packets arriving on the
// device are counted as dropped and never forwarded.
//
// QUIC is deliberately never decrypted here. BlockQUIC drops UDP/443 so
// clients fall back to TCP/TLS, which the MITM pipeline can capture; with
// Forward on, QUIC datagrams are relayed byte-for-byte and remain opaque.
type TUNUDPConfig struct {
	Enabled   bool     `json:"enabled,omitempty"`
	DNS       bool     `json:"dns,omitempty"`
	Forward   bool     `json:"forward,omitempty"`
	BlockQUIC bool     `json:"block_quic,omitempty"`
	Resolvers []string `json:"resolvers,omitempty"`
}

const (
	maxTUNResolvers = 4
	udpFlowTimeout  = 2 * time.Minute
	dnsTimeout      = 2 * time.Second
	// Each in-flight DNS query owns a goroutine for up to a resolver timeout,
	// so the number of concurrent queries on the virtual interface is bounded.
	maxInFlightDNS = 64
)

func (c TUNUDPConfig) Validate() error {
	if len(c.Resolvers) > maxTUNResolvers {
		return fmt.Errorf("TUN DNS 解析器过多（%d > %d）", len(c.Resolvers), maxTUNResolvers)
	}
	for _, r := range c.Resolvers {
		host := strings.TrimSpace(r)
		if h, p, err := net.SplitHostPort(host); err == nil {
			port, perr := strconv.Atoi(p)
			if perr != nil || port <= 0 || port > 65535 {
				return fmt.Errorf("TUN DNS 解析器 %q 端口无效", r)
			}
			host = h
		}
		ip := net.ParseIP(host)
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("TUN DNS 解析器 %q 不是合法 IPv4 地址", r)
		}
	}
	if c.Enabled && c.DNS && len(c.Resolvers) == 0 && len(systemResolvers()) == 0 {
		return fmt.Errorf("TUN DNS 代理需要至少一个解析器（-tun-udp-resolvers）")
	}
	return nil
}

func (c TUNUDPConfig) Normalised() TUNUDPConfig {
	out := TUNUDPConfig{
		Enabled: c.Enabled, DNS: c.DNS, Forward: c.Forward,
		BlockQUIC: c.BlockQUIC,
	}
	seen := make(map[string]bool)
	for _, r := range c.Resolvers {
		v := strings.TrimSpace(r)
		if v != "" && !seen[v] {
			seen[v] = true
			out.Resolvers = append(out.Resolvers, v)
		}
	}
	return out
}

// systemResolvers is a read-only peek at resolv.conf. The operator can always
// override it with explicit resolvers, which is what a captured device needs.
func systemResolvers() []string {
	f, err := os.Open("/etc/resolv.conf")
	if err != nil {
		return nil
	}
	defer f.Close()
	var out []string
	s := bufio.NewScanner(f)
	for s.Scan() {
		fields := strings.Fields(s.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if ip := net.ParseIP(fields[1]); ip != nil && ip.To4() != nil {
				out = append(out, ip.To4().String())
				if len(out) == maxTUNResolvers {
					break
				}
			}
		}
	}
	return out
}

type tunUDPFlow struct {
	conn net.Conn
	pkt  tunUDPPacket
	last time.Time
}

// tunUDPForwarder owns one UDP socket per 5-tuple, all dialed through the
// physical-egress guard, so forwarded datagrams can never re-enter the TUN
// device and become another packet to forward.
type tunUDPForwarder struct {
	p       *Proxy
	stack   *tunStack
	cfg     TUNUDPConfig
	gateway [4]byte

	mu       sync.Mutex
	flows    map[tunTuple]*tunUDPFlow
	closed   chan struct{}
	dnsSlots chan struct{}
	once     sync.Once
}

func newTUNUDPForwarder(p *Proxy, stack *tunStack, cfg TUNUDPConfig, gateway [4]byte) *tunUDPForwarder {
	return &tunUDPForwarder{
		p: p, stack: stack, cfg: cfg, gateway: gateway,
		flows: make(map[tunTuple]*tunUDPFlow), closed: make(chan struct{}),
		dnsSlots: make(chan struct{}, maxInFlightDNS),
	}
}

func (f *tunUDPForwarder) Close() {
	f.once.Do(func() {
		close(f.closed)
		f.mu.Lock()
		for key, flow := range f.flows {
			_ = flow.conn.Close()
			delete(f.flows, key)
		}
		f.mu.Unlock()
	})
}

// handle is called from the stack's readLoop for every parsed UDP datagram.
// It never blocks on DNS or a socket: both run on their own goroutines.
func (f *tunUDPForwarder) handle(pkt tunUDPPacket) {
	select {
	case <-f.closed:
		return
	default:
	}
	f.stack.stats.udpIn.Add(1)
	if !f.cfg.Enabled {
		f.stack.stats.udpDropped.Add(1)
		return
	}
	if f.cfg.BlockQUIC && pkt.dp == 443 {
		f.stack.stats.quicBlocked.Add(1)
		f.stack.stats.udpDropped.Add(1)
		return
	}
	if f.cfg.DNS && pkt.dp == 53 && pkt.dst == f.gateway {
		q, ok := parseDNSQuestion(pkt.payload)
		if !ok {
			if f.cfg.Forward {
				f.forward(pkt)
			} else {
				f.stack.stats.udpDropped.Add(1)
			}
			return
		}
		select {
		case f.dnsSlots <- struct{}{}:
		default:
			f.stack.stats.udpDropped.Add(1)
			return
		}
		f.stack.stats.dnsQueries.Add(1)
		go func() {
			defer func() { <-f.dnsSlots }()
			f.serveDNS(pkt, q)
		}()
		return
	}
	if f.cfg.Forward {
		f.forward(pkt)
		return
	}
	f.stack.stats.udpDropped.Add(1)
}

func (f *tunUDPForwarder) serveDNS(pkt tunUDPPacket, q dnsQuestion) {
	switch q.qtype {
	case 28: // AAAA: no IPv6 support, answer empty so clients use IPv4.
		f.stack.sendUDP(pkt.reply(dnsAReply(q, nil)))
		return
	case 1:
		// A queries are answered from the resolver's reply verbatim; the
		// question ID and QNAME already match the client's query.
	default:
	}
	for _, resolver := range f.resolvers() {
		answer, err := f.queryResolver(resolver, q)
		if err != nil {
			continue
		}
		f.stack.sendUDP(pkt.reply(answer))
		return
	}
	// No resolver reachable: answer with an empty NOERROR for every record
	// type rather than letting the client wait for a UDP timeout on each name.
	f.stack.sendUDP(pkt.reply(dnsAReply(q, nil)))
}

func (f *tunUDPForwarder) resolvers() []string {
	if len(f.cfg.Resolvers) > 0 {
		return f.cfg.Resolvers
	}
	return systemResolvers()
}

// queryResolver sends one question through the physical egress and only
// accepts an answer for that exact question. A stray or spoofed datagram on
// the socket must not be relayed to the client as if it were a DNS answer.
func (f *tunUDPForwarder) queryResolver(resolver string, q dnsQuestion) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	target := net.JoinHostPort(resolver, "53")
	if _, _, err := net.SplitHostPort(resolver); err == nil {
		target = resolver
	}
	conn, err := f.p.dialOutbound(ctx, "udp4", target)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(dnsTimeout))
	if _, err := conn.Write(q.raw); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := conn.Read(buf)
	if err != nil {
		return nil, err
	}
	if n < 12 {
		return nil, fmt.Errorf("DNS 应答过短")
	}
	answer := append([]byte(nil), buf[:n]...)
	if binary.BigEndian.Uint16(answer[0:2]) != q.id || answer[2]&0x80 == 0 {
		return nil, fmt.Errorf("DNS 应答与查询 ID / 类型不匹配")
	}
	if q.questionLen > 0 {
		if len(answer) < 12+q.questionLen ||
			!bytes.Equal(answer[12:12+q.questionLen], q.raw[12:12+q.questionLen]) {
			return nil, fmt.Errorf("DNS 应答的问题段不匹配")
		}
	}
	return answer, nil
}

func (f *tunUDPForwarder) forward(pkt tunUDPPacket) {
	key := pkt.tuple()
	f.mu.Lock()
	if f.isClosedLocked() {
		f.mu.Unlock()
		return
	}
	// Opportunistic idle cleanup keeps the flow table bounded on busy hosts.
	for k, flow := range f.flows {
		if time.Since(flow.last) > udpFlowTimeout {
			_ = flow.conn.Close()
			delete(f.flows, k)
		}
	}
	flow := f.flows[key]
	if flow != nil {
		flow.last = time.Now()
		f.mu.Unlock()
		f.writeFlow(flow, pkt)
		return
	}
	f.mu.Unlock()

	// Dial outside the flow lock: dialOutbound applies the physical-egress
	// socket options and can block, and holding f.mu would stall both the
	// stack's readLoop (which calls handle synchronously) and Close().
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	target := net.JoinHostPort(net.IP(pkt.dst[:]).String(), strconv.Itoa(int(pkt.dp)))
	conn, err := f.p.dialOutbound(ctx, "udp4", target)
	if err != nil {
		f.stack.stats.udpDropped.Add(1)
		return
	}

	f.mu.Lock()
	if f.isClosedLocked() {
		f.mu.Unlock()
		_ = conn.Close()
		return
	}
	// Another readLoop packet for the same tuple may have created the flow
	// while this dial was in flight. Reuse it rather than leaking a socket.
	if existing := f.flows[key]; existing != nil {
		existing.last = time.Now()
		f.mu.Unlock()
		_ = conn.Close()
		f.writeFlow(existing, pkt)
		return
	}
	flow = &tunUDPFlow{conn: conn, pkt: pkt, last: time.Now()}
	f.flows[key] = flow
	f.mu.Unlock()
	f.writeFlow(flow, pkt)
	go f.readFlow(key, flow)
}

func (f *tunUDPForwarder) writeFlow(flow *tunUDPFlow, pkt tunUDPPacket) {
	_ = flow.conn.SetDeadline(time.Now().Add(udpFlowTimeout))
	if _, err := flow.conn.Write(pkt.payload); err != nil {
		f.stack.stats.udpDropped.Add(1)
	}
}

func (f *tunUDPForwarder) readFlow(key tunTuple, flow *tunUDPFlow) {
	buf := make([]byte, 65535-udpHeaderLen-ipv4HeaderLen)
	for {
		n, err := flow.conn.Read(buf)
		if err != nil {
			break
		}
		select {
		case <-f.closed:
			return
		default:
		}
		f.stack.sendUDP(flow.pkt.reply(buf[:n]))
		f.mu.Lock()
		flow.last = time.Now()
		f.mu.Unlock()
	}
	f.mu.Lock()
	if f.flows[key] == flow {
		delete(f.flows, key)
	}
	f.mu.Unlock()
	_ = flow.conn.Close()
}

func (f *tunUDPForwarder) isClosedLocked() bool {
	select {
	case <-f.closed:
		return true
	default:
		return false
	}
}
