//go:build darwin

package capture

import (
	"context"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOutboundControlBindsPhysicalInterface proves the loop guard reaches a
// real socket: after Control runs, IP_BOUND_IF must carry the discovered
// physical interface index. A guide-only "fix" cannot pass this test.
func TestOutboundControlBindsPhysicalInterface(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	r := p.tunRules()
	if r == nil || !r.egress.valid() || r.egress.IP == nil || r.egress.Index <= 0 {
		t.Skip("no physical interface with an IPv4 address")
	}
	lc := net.ListenConfig{Control: p.outboundControl}
	ln, err := lc.Listen(context.Background(), "tcp", net.JoinHostPort(r.egress.IP.String(), "0"))
	if err != nil {
		t.Fatalf("listen on the physical address: %v", err)
	}
	defer ln.Close()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	idx, err := unix.GetsockoptInt(int(f.Fd()), unix.IPPROTO_IP, unix.IP_BOUND_IF)
	if err != nil {
		t.Fatalf("reading IP_BOUND_IF: %v", err)
	}
	if idx != r.egress.Index {
		t.Errorf("IP_BOUND_IF = %d, want physical interface index %d (%s)",
			idx, r.egress.Index, r.egress.Name)
	}
}
