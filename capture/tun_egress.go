package capture

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// tunEgress describes the physical interface our own sockets must use. Once
// 0.0.0.0/1 + 128.0.0.0/1 point at the virtual device, a plain net.Dial from
// this process would be routed back into the device, accepted as a brand new
// connection and forwarded again — the classic self-loop of VPN-style
// capture. Binding every self-initiated socket to the physical interface is
// the only fix that works even when the operator has already added the routes.
type tunEgress struct {
	Name    string
	Index   int
	IP      net.IP
	Gateway string
}

func (e tunEgress) valid() bool { return e.Name != "" && (e.Index > 0 || e.IP != nil) }

// tunRuntimeRules is the immutable, pre-compiled half of a TUNConfig. SetTUN
// swaps it as one unit so the packet path and the dial path never take a lock.
type tunRuntimeRules struct {
	inbound   tunRuleSet
	outbound  tunRuleSet
	exclude   []*net.IPNet
	autoHosts []string // self endpoints given as names (listener / upstream)
	egress    tunEgress
	// bind is true only when the device config is enabled. An inactive TUN
	// config must never change how ordinary proxy traffic is dialed.
	bind bool
}

// detectTUNEgress is read-only: it inspects interfaces and the kernel's route
// selection, never creates an interface and never changes the routing table.
// The UDP "probe" only asks the kernel which local address it would pick;
// net.Dial on UDP sends no packets.
func detectTUNEgress(preferred string) tunEgress {
	if name := strings.TrimSpace(preferred); name != "" {
		if e, ok := egressFromInterface(name); ok {
			e.Gateway = defaultGateway()
			return e
		}
	}
	// A documentation-range destination cannot receive real traffic, and UDP
	// connect() does not emit a packet, so this is a pure route lookup.
	if c, err := net.Dial("udp", "198.51.100.1:1"); err == nil {
		if udp, ok := c.LocalAddr().(*net.UDPAddr); ok {
			c.Close()
			if e, ok := egressFromIP(udp.IP); ok {
				e.Gateway = defaultGateway()
				return e
			}
		} else {
			c.Close()
		}
	}
	if e, ok := firstPhysicalEgress(); ok {
		e.Gateway = defaultGateway()
		return e
	}
	return tunEgress{}
}

func egressFromInterface(name string) (tunEgress, bool) {
	// A preferred interface comes straight from the operator: accepting a
	// virtual device here would pin our own sockets to the capture device,
	// turning the loop guard into the loop itself.
	if isVirtualTUN(name) {
		return tunEgress{}, false
	}
	it, err := net.InterfaceByName(name)
	if err != nil || it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
		return tunEgress{}, false
	}
	e := tunEgress{Name: it.Name, Index: it.Index}
	addrs, err := it.Addrs()
	if err != nil {
		return e, e.valid()
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		}
		if ip4 := ip.To4(); ip4 != nil {
			e.IP = append(net.IP(nil), ip4...)
			break
		}
	}
	return e, e.valid()
}

func egressFromIP(ip net.IP) (tunEgress, bool) {
	ip4 := ip.To4()
	if ip4 == nil {
		return tunEgress{}, false
	}
	ifs, err := net.Interfaces()
	if err != nil {
		return tunEgress{}, false
	}
	for _, it := range ifs {
		if isVirtualTUN(it.Name) || it.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := it.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			var candidate net.IP
			switch v := a.(type) {
			case *net.IPNet:
				candidate = v.IP
			case *net.IPAddr:
				candidate = v.IP
			}
			if candidate.To4() != nil && candidate.To4().Equal(ip4) {
				return tunEgress{Name: it.Name, Index: it.Index, IP: append(net.IP(nil), ip4...)}, true
			}
		}
	}
	return tunEgress{}, false
}

func firstPhysicalEgress() (tunEgress, bool) {
	ifs, err := net.Interfaces()
	if err != nil {
		return tunEgress{}, false
	}
	for _, it := range ifs {
		if isVirtualTUN(it.Name) || it.Flags&net.FlagUp == 0 || it.Flags&net.FlagLoopback != 0 {
			continue
		}
		e, ok := egressFromInterface(it.Name)
		if ok && e.IP != nil {
			return e, true
		}
	}
	return tunEgress{}, false
}

func isVirtualTUN(name string) bool {
	n := strings.ToLower(name)
	return strings.HasPrefix(n, "tun") || strings.HasPrefix(n, "utun") ||
		strings.HasPrefix(n, "wg") || strings.HasPrefix(n, "tap")
}

var (
	gatewayOnce   sync.Once
	gatewayCached string
)

// defaultGateway is a best-effort, read-only lookup of the physical default
// gateway. It only feeds printed exclusion routes; the runtime fix binds
// sockets and needs no gateway. Read-only inspection commands are allowed;
// no command here changes a system setting.
func defaultGateway() string {
	gatewayOnce.Do(func() { gatewayCached = probeDefaultGateway() })
	return gatewayCached
}

func probeDefaultGateway() string {
	switch runtime.GOOS {
	case "linux":
		data, err := os.ReadFile("/proc/net/route")
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(data), "\n")[1:] {
			f := strings.Fields(line)
			if len(f) < 3 || f[1] != "00000000" {
				continue
			}
			v, err := strconv.ParseUint(f[2], 16, 32)
			if err != nil || v == 0 {
				continue
			}
			b := make([]byte, 4)
			binary.LittleEndian.PutUint32(b, uint32(v))
			return net.IP(b).String()
		}
	case "darwin":
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		out, err := exec.CommandContext(ctx, "route", "-n", "get", "default").Output()
		if err != nil {
			return ""
		}
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) >= 2 && f[0] == "gateway:" {
				if ip := net.ParseIP(f[1]); ip != nil && ip.To4() != nil {
					return f[1]
				}
			}
		}
	}
	return ""
}

// outboundControl is net.Dialer.Control. It binds the socket before connect
// so the kernel cannot choose the virtual device as the route.
func (p *Proxy) outboundControl(network, address string, c syscall.RawConn) error {
	r := p.tun.compiled.Load()
	if r == nil || !r.bind || !r.egress.valid() {
		return nil
	}
	if network != "tcp" && network != "tcp4" && network != "udp" && network != "udp4" {
		return nil
	}
	// Loopback traffic never reaches the routing table's TUN routes; binding
	// it to a physical interface would break local upstreams and test origins.
	if tunLoopbackTarget(address) {
		return nil
	}
	var inner error
	if err := c.Control(func(fd uintptr) { inner = bindOutboundSocket(fd, r.egress) }); err != nil {
		return err
	}
	return inner
}

// dialOutbound is the single exit point for every connection opened by this
// process. http.Transport, opaque tunnels, the external proxy chain and
// liveness probes all go through it, so no dial can accidentally bypass the
// loop guard or the outbound rules.
func (p *Proxy) dialOutbound(ctx context.Context, network, address string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(address)
	if err != nil {
		host, portStr = address, ""
	}
	port, _ := strconv.Atoi(portStr)
	ip := net.ParseIP(host)
	if r := p.tun.compiled.Load(); r != nil {
		// Self endpoints win over rules: blocking our own listener or the
		// external proxy hop would break the app instead of protecting it.
		self := tunExcluded(r.exclude, ip) || tunSelfHost(r.autoHosts, host)
		if !self {
			switch r.outbound.Match(host, ip, port) {
			case TUNRuleBlock:
				p.tun.ruleBlocks.Add(1)
				return nil, fmt.Errorf("出站规则已阻止连接 %s", address)
			case TUNRuleDirect:
				p.tun.ruleDirects.Add(1)
			}
		}
		// Without a physical interface to bind to there is no way to keep our
		// own dials out of the device. Failing loudly is safer than silently
		// creating a packet storm that looks like "the app hangs".
		if r.bind && !r.egress.valid() && !tunLoopbackTarget(address) {
			return nil, fmt.Errorf("TUN 已启用但无法确定物理出口接口，拒绝可能回环的出站连接 %s", address)
		}
	}
	d := &net.Dialer{
		Timeout:   8 * time.Second,
		KeepAlive: 30 * time.Second,
		Control:   p.outboundControl,
	}
	return d.DialContext(ctx, network, address)
}

// dialOutboundAddr is the timeout-based wrapper used by the non-Transport
// paths (CONNECT tunnels, SOCKS5 dialers, upstream probes).
func (p *Proxy) dialOutboundAddr(address string, timeout time.Duration) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return p.dialOutbound(ctx, "tcp", address)
}

// outboundForward adapts the guarded dial path for libraries that take a
// proxy.Dialer instead of a DialContext function (golang.org/x/net/proxy).
// Passing a raw net.Dialer here would install only the socket binding and
// silently skip the outbound rules and the "no physical egress" refusal.
type outboundForward struct {
	p       *Proxy
	timeout time.Duration
}

func (d outboundForward) Dial(network, address string) (net.Conn, error) {
	// x/net/proxy only asks for TCP; refusing anything else is better than
	// silently downgrading the network to dialOutboundAddr's "tcp".
	if network != "tcp" && network != "tcp4" {
		return nil, fmt.Errorf("上游拨号不支持网络类型 %s", network)
	}
	return d.p.dialOutboundAddr(address, d.timeout)
}

// compileAndStore rebuilds the runtime snapshot from a validated config. It
// is called by SetTUN and by StartTUN (which refreshes the physical egress
// before the routes can be installed).
func (p *Proxy) compileAndStore(c TUNConfig, egress tunEgress) error {
	inbound, err := compileTUNRules(c.Inbound, false)
	if err != nil {
		return fmt.Errorf("进站规则无效: %w", err)
	}
	outbound, err := compileTUNRules(c.Outbound, true)
	if err != nil {
		return fmt.Errorf("出站规则无效: %w", err)
	}
	exclude, err := parseTUNExclusions(c.Exclude)
	if err != nil {
		return err
	}
	// Automatic exclusions: our own listener and the external proxy hop are
	// always "self" traffic, so they are added to the printed direct routes
	// without the operator having to list them by hand.
	var self []string
	if host, _, err := net.SplitHostPort(p.ListenAddr()); err == nil && host != "" {
		self = append(self, host)
	}
	cfg, _ := p.upstream.snapshot()
	if cfg.Enabled {
		if u, err := url.Parse(cfg.URL); err == nil {
			self = append(self, u.Hostname())
		}
	}
	var autoHosts []string
	for _, host := range self {
		host = strings.ToLower(strings.Trim(host, "[]"))
		if ip := net.ParseIP(host); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				exclude = append(exclude, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
			}
			continue
		}
		// A hostname stays a name: the dial path matches it textually, and no
		// blocking DNS lookup is done while installing a config.
		if host != "" {
			autoHosts = append(autoHosts, host)
		}
	}
	// On platforms without a device opener bindOutboundSocket is a no-op;
	// leaving bind=true there would claim a guard that cannot exist.
	p.tun.compiled.Store(&tunRuntimeRules{
		inbound: inbound, outbound: outbound, exclude: exclude,
		autoHosts: autoHosts, egress: egress, bind: c.Enabled && TUNSupported(),
	})
	return nil
}

func (p *Proxy) tunRules() *tunRuntimeRules { return p.tun.compiled.Load() }

// refreshTUNRules recompiles the runtime snapshot after a related setting
// changes (notably the upstream chain, whose endpoint is a self address).
// The already discovered egress is reused: probing again after the routes
// are installed could pick the virtual device.
func (p *Proxy) refreshTUNRules() {
	cfg := p.TUN()
	e := tunEgress{}
	if r := p.tunRules(); r != nil {
		e = r.egress
	}
	if !e.valid() {
		e = detectTUNEgress(cfg.Interface)
	}
	_ = p.compileAndStore(cfg, e)
}

func tunLoopbackTarget(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && (ip.IsLoopback() || ip.IsUnspecified())
}

func tunSelfHost(names []string, host string) bool {
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, n := range names {
		if n != "" && (n == host || mitmHostMatches(host, n)) {
			return true
		}
	}
	return false
}

// inboundAction is evaluated once per SYN by the userspace stack. It matches
// the destination (the original server address), which is what a captured
// connection's host selector means.
func (p *Proxy) inboundAction(src, dst [4]byte, sport, dport uint16) string {
	r := p.tunRules()
	if r == nil {
		return ""
	}
	action := r.inbound.Match(net.IP(dst[:]).String(), net.IP(dst[:]), int(dport))
	if action != "" {
		p.tun.ruleHits.Add(1)
	}
	return action
}

// tunMergedExclusions adds the self endpoints that can be expressed as route
// commands (numeric, non-loopback IPv4) to the operator's exclude list. The
// runtime dial guard already knows these; the printed commands are for other
// local services, so a hostname is intentionally left to -tun-exclude.
func tunMergedExclusions(in []string, listenAddr, upstreamURL string) []string {
	out := append([]string(nil), in...)
	seen := make(map[string]bool, len(out))
	for _, v := range out {
		seen[v] = true
	}
	add := func(host string) {
		ip := net.ParseIP(strings.Trim(strings.TrimSpace(host), "[]"))
		ip4 := ip.To4()
		if ip4 == nil || ip4.IsLoopback() || ip4.IsUnspecified() {
			return
		}
		if s := ip4.String(); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if host, _, err := net.SplitHostPort(listenAddr); err == nil {
		add(host)
	}
	if u, err := url.Parse(strings.TrimSpace(upstreamURL)); err == nil {
		add(u.Hostname())
	}
	return out
}
