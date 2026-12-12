package capture

import (
	"encoding/binary"
	"testing"
)

func TestTUNPacketRoundTripKeepsChecksumsAndFields(t *testing.T) {
	p := tunPacket{
		src: [4]byte{198, 18, 0, 1}, dst: [4]byte{10, 0, 0, 2},
		sp: 80, dp: 51234, seq: 0x11223344, ack: 0x55667788,
		flags: tcpSyn | tcpAck, window: 65535, mss: 1460,
		payload: []byte("hello tun"),
	}
	b := p.serialise()
	got, ok := parseIPv4TCP(b)
	if !ok {
		t.Fatal("a packet we just serialised failed to parse")
	}
	if got.src != p.src || got.dst != p.dst || got.sp != p.sp || got.dp != p.dp {
		t.Errorf("addresses drifted: %+v", got)
	}
	if got.seq != p.seq || got.ack != p.ack || got.flags != p.flags {
		t.Errorf("TCP header drifted: %+v", got)
	}
	if string(got.payload) != string(p.payload) {
		t.Errorf("payload = %q, want %q", got.payload, p.payload)
	}
	if got.mss != 1460 {
		t.Errorf("SYN MSS = %d, want 1460", got.mss)
	}
	if len(b) != ipv4HeaderLen+tcpHeaderLen+4+len(p.payload) {
		t.Errorf("serialised length = %d", len(b))
	}
}

func TestTUNPacketRejectsCorruptAndUnsupportedPackets(t *testing.T) {
	good := tunPacket{
		src: [4]byte{198, 18, 0, 1}, dst: [4]byte{10, 0, 0, 2},
		sp: 80, dp: 51234, seq: 1, ack: 2, flags: tcpAck, window: 65535,
		payload: []byte("abc"),
	}.serialise()
	cases := map[string][]byte{
		"short":       good[:10],
		"ipv6":        append([]byte{0x60}, good[1:]...),
		"udp":         nil,
		"bad ip sum":  nil,
		"bad tcp sum": nil,
		"fragment":    nil,
	}
	udp := append([]byte(nil), good...)
	udp[9] = 17
	cases["udp"] = udp
	badIP := append([]byte(nil), good...)
	badIP[10] ^= 0xff
	cases["bad ip sum"] = badIP
	badTCP := append([]byte(nil), good...)
	badTCP[ipv4HeaderLen+16] ^= 0xff
	cases["bad tcp sum"] = badTCP
	frag := append([]byte(nil), good...)
	binary.BigEndian.PutUint16(frag[6:8], 0x2000)
	cases["fragment"] = frag
	for name, b := range cases {
		if _, ok := parseIPv4TCP(b); ok {
			t.Errorf("%s packet was accepted", name)
		}
	}
}

func TestTUNChecksumIsOneComplementAndMSSTable(t *testing.T) {
	if got := checksum([]byte{0, 1, 0xf2, 0x03}); got == 0xffff || got == 0 {
		t.Errorf("degenerate checksum %#x", got)
	}
	if got := tcpSynMSS([]byte{2, 4, 5, 0xb4, 1, 1, 0}); got != 1460 {
		t.Errorf("tcpSynMSS = %d, want 1460", got)
	}
	if got := tcpSynMSS([]byte{1, 1, 0}); got != 0 {
		t.Errorf("tcpSynMSS on NOP/EOL = %d, want 0", got)
	}
}

func TestTUNTupleReverseAndAddr(t *testing.T) {
	k := tunTuple{src: [4]byte{1, 2, 3, 4}, dst: [4]byte{5, 6, 7, 8}, sp: 1234, dp: 80}
	r := k.reverse()
	if r.src != k.dst || r.dst != k.src || r.sp != k.dp || r.dp != k.sp {
		t.Errorf("reverse = %+v", r)
	}
	a := tunAddr{ip: [4]byte{192, 0, 2, 1}, port: 443}
	if a.String() != "192.0.2.1:443" || a.Network() != "tcp" {
		t.Errorf("addr = %s / %s", a.String(), a.Network())
	}
}
