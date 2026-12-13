package capture

import (
	"encoding/binary"
	"strings"
)

// The userspace stack's UDP half is intentionally small: IPv4 packets only,
// no fragmentation, no QUIC decoding. DNS queries addressed to the virtual
// gateway are answered locally (or forwarded through the physical egress);
// other UDP datagrams are forwarded through a 5-tuple NAT built in
// tun_udp_proxy.go. Packet codecs stay pure functions so they can be tested
// without opening a device.

const udpHeaderLen = 8

type tunUDPPacket struct {
	src, dst [4]byte
	sp, dp   uint16
	payload  []byte
}

func (p tunUDPPacket) tuple() tunTuple {
	return tunTuple{src: p.src, dst: p.dst, sp: p.sp, dp: p.dp}
}

// parseIPv4UDP validates the IPv4 header and the UDP pseudo-header checksum.
// A zero UDP checksum means the sender omitted it (legal for IPv4); anything
// else that fails is dropped rather than partially interpreted.
func parseIPv4UDP(b []byte) (tunUDPPacket, bool) {
	if len(b) < ipv4HeaderLen+udpHeaderLen {
		return tunUDPPacket{}, false
	}
	if b[0]>>4 != 4 || b[0]&0x0f < 5 {
		return tunUDPPacket{}, false
	}
	ihl := int(b[0]&0x0f) * 4
	total := int(binary.BigEndian.Uint16(b[2:4]))
	if ihl < ipv4HeaderLen || total < ihl+udpHeaderLen || total > len(b) {
		return tunUDPPacket{}, false
	}
	if b[9] != 17 { // IPPROTO_UDP
		return tunUDPPacket{}, false
	}
	if b[6]&0x20 != 0 || binary.BigEndian.Uint16(b[6:8])&0x1fff != 0 {
		return tunUDPPacket{}, false // fragments are not reassembled
	}
	if ipChecksum(b[:ihl]) != 0 {
		return tunUDPPacket{}, false
	}
	udp := b[ihl:total]
	length := int(binary.BigEndian.Uint16(udp[4:6]))
	if length < udpHeaderLen || length > len(udp) {
		return tunUDPPacket{}, false
	}
	p := tunUDPPacket{
		sp:      binary.BigEndian.Uint16(udp[0:2]),
		dp:      binary.BigEndian.Uint16(udp[2:4]),
		payload: append([]byte(nil), udp[udpHeaderLen:length]...),
	}
	copy(p.src[:], b[12:16])
	copy(p.dst[:], b[16:20])
	if sum := binary.BigEndian.Uint16(udp[6:8]); sum != 0 {
		pseudo := make([]byte, 12+length)
		copy(pseudo[0:4], b[12:16])
		copy(pseudo[4:8], b[16:20])
		pseudo[9] = 17
		binary.BigEndian.PutUint16(pseudo[10:12], uint16(length))
		copy(pseudo[12:], udp[:length])
		// The checksum field must read as zero inside the verified buffer.
		pseudo[12+6], pseudo[12+7] = 0, 0
		if checksum(pseudo) != sum {
			return tunUDPPacket{}, false
		}
	}
	return p, true
}

// reply builds the reverse-direction datagram with valid IPv4 and UDP
// checksums. The caller supplies the response payload.
func (p tunUDPPacket) reply(payload []byte) []byte {
	udpLen := udpHeaderLen + len(payload)
	total := ipv4HeaderLen + udpLen
	b := make([]byte, total)
	ip := b[:ipv4HeaderLen]
	ip[0], ip[1] = 0x45, 0
	binary.BigEndian.PutUint16(ip[2:4], uint16(total))
	binary.BigEndian.PutUint16(ip[6:8], 0x4000) // DF
	ip[8], ip[9] = 64, 17
	copy(ip[12:16], p.dst[:])
	copy(ip[16:20], p.src[:])
	binary.BigEndian.PutUint16(ip[10:12], ipChecksum(ip))

	udp := b[ipv4HeaderLen:]
	binary.BigEndian.PutUint16(udp[0:2], p.dp)
	binary.BigEndian.PutUint16(udp[2:4], p.sp)
	binary.BigEndian.PutUint16(udp[4:6], uint16(udpLen))
	copy(udp[udpHeaderLen:], payload)

	pseudo := make([]byte, 12+udpLen)
	copy(pseudo[0:4], p.dst[:])
	copy(pseudo[4:8], p.src[:])
	pseudo[9] = 17
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(udpLen))
	copy(pseudo[12:], udp)
	binary.BigEndian.PutUint16(udp[6:8], checksum(pseudo))
	return b
}

// dnsQuestion parses the minimum DNS query shape we need to answer with A
// records: header (12 bytes), one QNAME, QTYPE and QCLASS. Everything else is
// forwarded untouched through the physical egress.
type dnsQuestion struct {
	id    uint16
	name  string
	qtype uint16
	raw   []byte
	// questionLen is the exact byte length of the question section after the
	// 12-byte header (QNAME labels, terminator, QTYPE, QCLASS). Labels may
	// contain zero bytes, so finding the terminator byte-by-byte is unsafe.
	questionLen int
}

func parseDNSQuestion(b []byte) (dnsQuestion, bool) {
	if len(b) < 12 {
		return dnsQuestion{}, false
	}
	q := dnsQuestion{id: binary.BigEndian.Uint16(b[0:2]), raw: append([]byte(nil), b...)}
	if b[2]&0x80 != 0 || binary.BigEndian.Uint16(b[4:6]) != 1 {
		return dnsQuestion{}, false // not a standard query with one question
	}
	var labels []string
	i := 12
	for i < len(b) {
		n := int(b[i])
		i++
		if n == 0 {
			break
		}
		if n > 63 || i+n > len(b) {
			return dnsQuestion{}, false
		}
		labels = append(labels, string(b[i:i+n]))
		i += n
	}
	if i+4 > len(b) || len(labels) == 0 {
		return dnsQuestion{}, false
	}
	q.name = strings.Join(labels, ".")
	q.qtype = binary.BigEndian.Uint16(b[i : i+2])
	q.questionLen = i + 4 - 12 // i is an absolute index into the whole message
	return q, true
}

// dnsAReply builds a NOERROR response with one A record per IPv4 answer, or
// an empty NOERROR answer for AAAA and unsupported types. An empty AAAA
// answer is deliberate: the stack cannot carry IPv6, so advertising no IPv6
// address makes clients fall back to IPv4 which the TUN stack can capture.
func dnsAReply(q dnsQuestion, ips [][4]byte) []byte {
	count := len(ips)
	// Copy the question section verbatim so the client can match the ID and
	// QNAME, then append answers with a pointer to the name at offset 12.
	if q.questionLen < 5 || len(q.raw) < 12+q.questionLen {
		return nil
	}
	question := append([]byte(nil), q.raw[12:12+q.questionLen]...)
	out := make([]byte, 12, 12+len(question)+count*16)
	binary.BigEndian.PutUint16(out[0:2], q.id)
	out[2], out[3] = 0x81, 0x80 // response, recursion desired/available
	binary.BigEndian.PutUint16(out[4:6], 1)
	binary.BigEndian.PutUint16(out[6:8], uint16(count))
	out = append(out, question...)
	for _, ip := range ips {
		rr := make([]byte, 16)
		rr[0], rr[1] = 0xc0, 0x0c                // name pointer
		binary.BigEndian.PutUint16(rr[2:4], 1)   // A
		binary.BigEndian.PutUint16(rr[4:6], 1)   // IN
		binary.BigEndian.PutUint32(rr[6:10], 60) // TTL
		binary.BigEndian.PutUint16(rr[10:12], 4)
		copy(rr[12:16], ip[:])
		out = append(out, rr...)
	}
	return out
}
