package capture

import (
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// strictTUN models a real OS file: a second Close is an error, not a no-op.
// The memory device used by the handshake tests is idempotent, so it cannot
// catch a stop path that closes the same descriptor twice.
type strictTUN struct {
	closed chan struct{}
	closes atomic.Int32
}

func newStrictTUN() *strictTUN { return &strictTUN{closed: make(chan struct{})} }

func (d *strictTUN) Name() string { return "strict0" }
func (d *strictTUN) Read([]byte) (int, error) {
	<-d.closed
	return 0, io.EOF
}
func (d *strictTUN) Write(b []byte) (int, error) { return len(b), nil }
func (d *strictTUN) Close() error {
	if d.closes.Add(1) == 1 {
		close(d.closed)
		return nil
	}
	return os.ErrClosed
}

func TestTUNReviewStopTUNClosesTheDeviceExactlyOnce(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newStrictTUN()
	stack := newTUNStack(dev, 1500)
	p.tun.mu.Lock()
	p.tun.dev, p.tun.stack = dev, stack
	p.tun.runtime = TUNRuntime{Running: true, State: "运行中", Name: dev.Name()}
	p.tun.mu.Unlock()
	go stack.readLoop()

	if err := p.StopTUN(); err != nil {
		t.Fatalf("StopTUN reported a double-close error: %v", err)
	}
	if got := dev.closes.Load(); got != 1 {
		t.Errorf("device Close calls = %d, want 1", got)
	}
	st := p.TUNStatus()
	if st.Running || st.State != "关闭" || st.Error != "" {
		t.Errorf("runtime after stop = %+v", st)
	}
}

func TestTUNReviewDisablingConfigStopsTheRunningDevice(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := newStrictTUN()
	stack := newTUNStack(dev, 1500)
	p.tun.mu.Lock()
	p.tun.dev, p.tun.stack = dev, stack
	p.tun.runtime = TUNRuntime{Running: true, State: "运行中", Name: dev.Name()}
	p.tun.mu.Unlock()
	go stack.readLoop()

	cfg := DefaultTUNConfig()
	cfg.Enabled = false
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	if got := dev.closes.Load(); got != 1 {
		t.Errorf("device Close calls = %d, want 1", got)
	}
	st := p.TUNStatus()
	if st.Running || st.State != "关闭" {
		t.Errorf("disabled config left a live device: %+v", st)
	}
}

// failingTUN returns an unexpected read error without ever being closed.
type failingTUN struct{ *memTUN }

func (d *failingTUN) Read([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }

func TestTUNReviewDeviceReadFailureIsVisibleInStatus(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	dev := &failingTUN{newMemTUN()}
	stack := newTUNStack(dev, 1500)
	p.tun.mu.Lock()
	p.tun.dev, p.tun.stack = dev, stack
	p.tun.runtime = TUNRuntime{Running: true, State: "运行中", Name: dev.Name()}
	p.tun.mu.Unlock()
	stack.onExit = func(err error) { p.onTUNDeviceExit(dev, err) }
	go stack.readLoop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		st := p.TUNStatus()
		if st.State == "异常" {
			if st.Running || st.Error == "" {
				t.Errorf("unexpected device exit status: %+v", st)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("readLoop died but the status row still says 运行中")
}

func TestTUNReviewValidateRejectsIPv6RoutesAndDNS(t *testing.T) {
	// The userspace stack only parses IPv4/TCP. Accepting an IPv6 route or
	// resolver produces commands that cannot work on the virtual interface.
	cases := map[string]func(*TUNConfig){
		"ipv6 route": func(c *TUNConfig) { c.Routes = []string{"2001:db8::/32"} },
		"ipv6 dns":   func(c *TUNConfig) { c.DNS = []string{"2001:db8::1"} },
	}
	for name, mod := range cases {
		c := DefaultTUNConfig()
		mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted by an IPv4-only stack", name)
		}
	}
}

func TestTUNReviewDefaultsDoNotRedirectDNSIntoTheDeadStack(t *testing.T) {
	c := DefaultTUNConfig()
	if len(c.DNS) != 0 {
		t.Fatalf("default DNS points into the virtual interface: %v", c.DNS)
	}
	joined := ""
	for _, cmd := range tunCommands(c, true) {
		joined += strings.Join(cmd, " ") + "\n"
	}
	if strings.Contains(joined, "-setdnsservers") {
		t.Errorf("default guide rewrites system DNS:\n%s", joined)
	}
	if !strings.Contains(TUNGuide(c), "保持系统现有配置") {
		t.Error("guide does not explain that DNS is untouched")
	}
}

func TestTUNReviewLinuxCommandsAssignTheInterfaceAddress(t *testing.T) {
	c := DefaultTUNConfig()
	c.Name = "tun-review"
	c.Address = "198.18.0.1/16"
	on := linuxTUNCommands(c, true, tunEgress{})
	var addrCmd []string
	for _, cmd := range on {
		if len(cmd) > 2 && cmd[2] == "addr" {
			addrCmd = cmd
			break
		}
	}
	if addrCmd == nil {
		t.Fatal("enable commands never assign an address")
	}
	if strings.Join(addrCmd, " ") != "sudo ip addr add 198.18.0.1/16 dev tun-review" {
		t.Errorf("address command = %v", addrCmd)
	}
}

func TestTUNReviewDarwinCommandsRestoreDNSOnDisable(t *testing.T) {
	c := DefaultTUNConfig()
	c.DNS = []string{"198.18.0.1"}
	on := darwinTUNCommands(c, true, tunEgress{})
	off := darwinTUNCommands(c, false, tunEgress{})
	joinedOn, joinedOff := "", ""
	for _, cmd := range on {
		joinedOn += strings.Join(cmd, " ") + "\n"
	}
	for _, cmd := range off {
		joinedOff += strings.Join(cmd, " ") + "\n"
	}
	if !strings.Contains(joinedOn, "-setdnsservers") {
		t.Fatal("enable commands do not configure DNS")
	}
	// Setting DNS without a matching restore leaves the machine pointing at
	// a resolver that no longer exists once the device is gone.
	if !strings.Contains(joinedOff, "-setdnsservers") || !strings.Contains(joinedOff, "empty") {
		t.Errorf("disable commands do not restore DNS:\n%s", joinedOff)
	}
	if !strings.Contains(TUNGuide(c), "networksetup -listallnetworkservices") {
		t.Error("guide never explains how to pick the real network service")
	}
}

func TestTUNReviewMSSOptionLengthIsValidated(t *testing.T) {
	// kind=2 (MSS) with length=3 is malformed: its two "value" bytes must not
	// be interpreted as an MSS and used to size every subsequent segment.
	if got := tcpSynMSS([]byte{2, 3, 5, 0xb4}); got != 0 {
		t.Errorf("tcpSynMSS on a short MSS option = %d, want 0", got)
	}
	if got := tcpSynMSS([]byte{2, 4, 5, 0xb4, 0}); got != 1460 {
		t.Errorf("tcpSynMSS on a valid option = %d", got)
	}
}

// deadlineTUN moves the write deadline into the past during the first segment
// of a multi-segment Write. net.Conn requires SetWriteDeadline to affect the
// whole write, not only its first byte.
type deadlineTUN struct {
	*memTUN
	conn atomic.Pointer[tunConn]
}

func (d *deadlineTUN) Write(b []byte) (int, error) {
	if c := d.conn.Load(); c != nil {
		c.writeDL.Store(time.Now().Add(-time.Second))
	}
	return d.memTUN.Write(b)
}

func TestTUNReviewWriteDeadlineAppliesToEverySegment(t *testing.T) {
	dev := newMemTUN()
	wrapper := &deadlineTUN{memTUN: dev}
	stack := newTUNStack(wrapper, 1500)
	go stack.readLoop()
	defer stack.Close()
	conn, _ := tunHandshake(t, dev, stack)
	tc := conn.(*tunConn)
	wrapper.conn.Store(tc)

	payload := make([]byte, tc.mss*8)
	n, err := tc.Write(payload)
	ne, ok := err.(net.Error)
	if !ok || !ne.Timeout() || n >= len(payload) {
		t.Errorf("Write ignored a deadline set mid-write: n=%d err=%v", n, err)
	}
}

func TestTUNReviewRelayRecordsRequestBytes(t *testing.T) {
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
	// A FIN closes the client's reader so the relay finishes without waiting
	// for its 2s bail-out timer.
	dev.toStack <- client(1006, resp.seq+uint32(len(resp.payload)), tcpFin|tcpAck, nil)

	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		snap := store.Snapshot()
		if len(snap) > 0 && snap[0].Status == "TUNNEL" && snap[0].ReqSize > 0 {
			if snap[0].ReqSize != 5 {
				t.Errorf("tunnel ReqSize = %d, want 5", snap[0].ReqSize)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("relay never recorded the uploaded bytes")
}

// A TLS-terminated global-capture connection must keep the source that
// produced it, otherwise is:tun/flag:tun silently lose every HTTPS session.
func TestTUNReviewMITMConnKeepsTheCapturedSource(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("tun-mitm-ok"))
	}))
	defer origin.Close()
	host := strings.TrimPrefix(origin.URL, "https://")
	store := NewStore()
	p := NewProxy("127.0.0.1:0", store)
	if err := p.SetInsecureUpstream(true); err != nil {
		t.Fatal(err)
	}
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	serverSide, clientSide := net.Pipe()
	defer serverSide.Close()
	defer clientSide.Close()
	go p.serveMITMConn(serverSide, nil, host, "10.0.0.2:51234", "tun")

	tlsClient := tls.Client(clientSide, &tls.Config{InsecureSkipVerify: true})
	if err := tlsClient.Handshake(); err != nil {
		t.Fatalf("TLS handshake through the TUN terminator: %v", err)
	}
	if _, err := tlsClient.Write([]byte("GET /tun-mitm HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 256)
	_ = tlsClient.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, _ := tlsClient.Read(buf)
	if !strings.Contains(string(buf[:n]), "tun-mitm-ok") {
		t.Fatalf("decrypted response = %q", buf[:n])
	}
	snap := store.Snapshot()
	if len(snap) != 1 {
		t.Fatalf("sessions = %d", len(snap))
	}
	if snap[0].Source != "tun" || !snap[0].MITM {
		t.Errorf("TUN MITM session lost its provenance: %+v", snap[0])
	}
	if len(FilterRecords(snap, "is:tun")) != 1 {
		t.Error("is:tun cannot find a decrypted global-capture session")
	}
}
