//go:build linux

package capture

import (
	"context"
	"net"
	"testing"

	"golang.org/x/sys/unix"
)

// TestOutboundControlBindsPhysicalInterface proves the loop guard reaches a
// real socket: SO_BINDTODEVICE must carry the discovered physical interface.
func TestOutboundControlBindsPhysicalInterface(t *testing.T) {
	if !tunHasPrivilege() {
		t.Skip("SO_BINDTODEVICE needs CAP_NET_RAW")
	}
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	r := p.tunRules()
	if r == nil || !r.egress.valid() || r.egress.IP == nil {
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
	name, err := unix.GetsockoptString(int(f.Fd()), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
	if err != nil {
		t.Fatalf("reading SO_BINDTODEVICE: %v", err)
	}
	if name != r.egress.Name {
		t.Errorf("SO_BINDTODEVICE = %q, want %q", name, r.egress.Name)
	}
}
