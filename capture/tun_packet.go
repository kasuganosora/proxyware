package capture

import (
	"encoding/binary"
	"net/netip"
)

// The userspace stack only needs the IPv4 + TCP subset that a TUN device
// hands us: HTTP/HTTPS are TCP, and every other protocol is passed through by
// the kernel's own routing (we simply ignore its packets). Keeping the packet
// codec as pure functions makes the handshake testable without a device.

const (
	tcpFin uint8 = 0x01
	tcpSyn uint8 = 0x02
	tcpRst uint8 = 0x04
	tcpPsh uint8 = 0x08
	tcpAck uint8 = 0x10

	ipv4HeaderLen = 20
	tcpHeaderLen  = 20
)

type tunTuple struct {
	src, dst [4]byte
	sp, dp   uint16
}

func (t tunTuple) reverse() tunTuple {
	return tunTuple{src: t.dst, dst: t.src, sp: t.dp, dp: t.sp}
}

type tunPacket struct {
	src, dst [4]byte
	sp, dp   uint16
	seq, ack uint32
	flags    uint8
	window   uint16
	mss      uint16 // parsed from SYN options
	payload  []byte
}

func (p tunPacket) tuple() tunTuple {
	return tunTuple{src: p.src, dst: p.dst, sp: p.sp, dp: p.dp}
}

// parseIPv4TCP validates the IPv4 header, the pseudo-header checksum and the
// minimum TCP header length. Fragmented, non-TCP or malformed packets are
// rejected rather than partially interpreted.
func parseIPv4TCP(b []byte) (tunPacket, bool) {
	if len(b) < ipv4HeaderLen+tcpHeaderLen {
		return tunPacket{}, false
	}
	if b[0]>>4 != 4 || b[0]&0x0f < 5 {
		return tunPacket{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < ipv4HeaderLen || total < ihl+tcpHeaderLen || total > len(b) {
		return tunPacket{}, false
	}
	if b[9] != 6 { // IPPROTO_TCP
		return tunPacket{}, false
	}
	if b[6]&0x20 != 0 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return tunPacket{}, false // fragments are not reassembled
	}
	if ipChecksum(b[:ihl]) != 0 {
		return tunPacket{}, false
	}
	tcp := b[ihl:total]
	off := int(tcp[12]>>4) * 4
	if off < tcpHeaderLen || off > len(tcp) {
		return tunPacket{}, false
	}
	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], b[12:16])
	copy(pseudo[4:8], b[16:20])
	pseudo[8], pseudo[9] = 0, 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	if checksum(pseudo) != 0 {
		return tunPacket{}, false
	}
	p := tunPacket{
		sp:      binary.BigEndian.Uint16(tcp[0:2]),
		dp:      binary.BigEndian.Uint16(tcp[2:4]),
		seq:     binary.BigEndian.Uint32(tcp[4:8]),
		ack:     binary.BigEndian.Uint32(tcp[8:12]),
		flags:   tcp[13],
		window:  binary.BigEndian.Uint16(tcp[14:16]),
		payload: append([]byte(nil), tcp[off:]...),
	}
	copy(p.src[:], b[12:16])
	copy(p.dst[:], b[16:20])
	if p.flags&tcpSyn != 0 {
		p.mss = tcpSynMSS(tcp[tcpHeaderLen:off])
	}
	return p, true
}

func tcpSynMSS(opts []byte) uint16 {
	for i := 0; i < len(opts); {
		switch opts[i] {
		case 0, 1: // EOL, NOP
			i++
		case 2: // MSS: kind(1) + length(1) + value(2), length must be 4
			if i+4 <= len(opts) && opts[i+1] == 4 {
				return binary.BigEndian.Uint16(opts[i+2 : i+4])
			}
			return 0
		default:
			if i+1 >= len(opts) || opts[i+1] < 2 {
				return 0
			}
			i += int(opts[i+1])
		}
	}
	return 0
}

// serialise builds the reply packet (source/destination swapped) with correct
// IPv4 and TCP checksums. A SYN-ACK carries the MSS option so the peer never
// sends a segment larger than the virtual device's MTU.
func (p tunPacket) serialise() []byte {
	optsLen := 0
	if p.flags&tcpSyn != 0 && p.mss > 0 {
		optsLen = 4
	}
	hlen := tcpHeaderLen + optsLen
	total := ipv4HeaderLen + hlen + len(p.payload)
	b := make([]byte, total)
	ip := b[:ipv4HeaderLen]
	ip[0], ip[1] = 0x45, 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8], ip[9] = 64, 6
	copy(ip[12:16], p.src[:])
	copy(ip[16:20], p.dst[:])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

	tcp := b[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(tcp[0:2], p.sp)
	binary.BigEndian.PutUint16(tcp[2:4], p.dp)
	binary.BigEndian.PutUint32(tcp[4:8], p.seq)
	binary.BigEndian.PutUint32(tcp[8:12], p.ack)
	tcp[12] = uint8(hlen/4) << 4
	tcp[13] = p.flags
	binary.BigEndian.PutUint16(tcp[14:16], p.window)
	if optsLen > 0 {
		tcp[20], tcp[21] = 2, 4
		binary.BigEndian.PutUint16(tcp[22:24], p.mss)
	}
	copy(tcp[hlen:], p.payload)

	pseudo := make([]byte, 12+len(tcp))
	copy(pseudo[0:4], p.src[:])
	copy(pseudo[4:8], p.dst[:])
	pseudo[8], pseudo[9] = 0, 6
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(tcp)))
	copy(pseudo[12:], tcp)
	binary.BigEndian.PutUint16(tcp[16:18], checksum(pseudo))
	return b
}

func ipChecksum(b []byte) uint16 { return checksum(b) }

func checksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

// tunAddr is a net.Addr for a connection terminated in the userspace stack.
type tunAddr struct {
	ip   [4]byte
	port uint16
}

func (a tunAddr) Network() string { return "tcp" }
func (a tunAddr) String() string {
	return netip.AddrFrom4(a.ip).String() + ":" + itoa(uint32(a.port))
}

func itoa(v uint32) string {
	if v == 0 {
		return "0"
	}
	var buf [10]byte
	i := len(buf)
	for v > 0 {
		i--
		buf[i] = byte('0' + v%10)
		v /= 10
	}
	return string(buf[i:])
}
