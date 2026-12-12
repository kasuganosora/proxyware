package capture

import (
	"bufio"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

// UpstreamConfig describes an external proxy that this proxy chains to.
// Proxyman calls this an "External Proxy"; Charles calls it an "upstream
// proxy". Without one, every hop goes directly to the origin.
//
// URL accepts http://, https:// (HTTP proxy over TLS), socks5:// and
// socks5h://. Credentials travel in the URL's userinfo, which is the same
// shape Go's own HTTP_PROXY uses. Bypass hosts go DIRECT; they reuse the
// wildcard semantics of the MITM scope.
type UpstreamConfig struct {
	Enabled bool     `json:"enabled,omitempty"`
	URL     string   `json:"url,omitempty"`
	Bypass  []string `json:"bypass,omitempty"`
}

const maxUpstreamBypass = 32

// Validate rejects configurations that would silently turn into a DIRECT hop
// or an unproxyable transport. A disabled config may keep a stale URL so an
// operator can toggle the chain off without retyping it.
func (c UpstreamConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	if strings.TrimSpace(c.URL) == "" {
		return fmt.Errorf("上游代理地址为空")
	}
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil {
		return fmt.Errorf("上游代理地址 %q 无效: %w", c.URL, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return fmt.Errorf("不支持的上游代理协议 %q（可用 http/https/socks5/socks5h）", u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("上游代理地址缺少主机")
	}
	if u.Port() == "" {
		return fmt.Errorf("上游代理地址缺少端口")
	}
	if u.Path != "" && u.Path != "/" {
		return fmt.Errorf("上游代理地址不支持路径 %q", u.Path)
	}
	if len(c.Bypass) > maxUpstreamBypass {
		return fmt.Errorf("上游绕过列表过长（%d > %d）", len(c.Bypass), maxUpstreamBypass)
	}
	return nil
}

// Kind is the short, width-safe label used by the GUI and CLI status lines.
func (c UpstreamConfig) Kind() string {
	if !c.Enabled || strings.TrimSpace(c.URL) == "" {
		return "直连"
	}
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil {
		return "直连"
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		return "SOCKS5"
	case "https":
		return "HTTPS"
	default:
		return "HTTP"
	}
}

// ShortURL hides credentials in status text while keeping the endpoint
// recognisable. Passwords must never be rendered into a UI label.
func (c UpstreamConfig) ShortURL() string {
	u, err := url.Parse(strings.TrimSpace(c.URL))
	if err != nil || !c.Enabled {
		return ""
	}
	if u.User != nil {
		u.User = url.User(u.User.Username())
	}
	return u.Scheme + "://" + u.Host
}

// upstreamState holds the live chain configuration plus the last liveness
// probe. The transport's Proxy callback reads it on every RoundTrip, so it is
// guarded separately from p.mu (which Start/Stop hold while opening sockets).
type upstreamState struct {
	mu       sync.RWMutex
	cfg      UpstreamConfig
	url      *url.URL
	checked  time.Time
	checkErr error
}

func (s *upstreamState) snapshot() (UpstreamConfig, *url.URL) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.Bypass = append([]string(nil), s.cfg.Bypass...)
	return out, s.url
}

func (s *upstreamState) set(cfg UpstreamConfig, u *url.URL) {
	out := cfg
	out.Bypass = append([]string(nil), cfg.Bypass...)
	s.mu.Lock()
	s.cfg, s.url, s.checked, s.checkErr = out, u, time.Time{}, nil
	s.mu.Unlock()
}

func (s *upstreamState) record(err error) {
	s.mu.Lock()
	s.checked, s.checkErr = time.Now(), err
	s.mu.Unlock()
}

func (s *upstreamState) check() (bool, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.checked.IsZero(), s.checkErr
}

// SetUpstream installs (or clears) the external proxy. Unlike TLSClientConfig,
// this is safe on a running proxy: the transport's Proxy callback reads the
// state under a lock instead of the field being reassigned under live traffic.
func (p *Proxy) SetUpstream(cfg UpstreamConfig) error {
	clean := UpstreamConfig{
		Enabled: cfg.Enabled,
		URL:     strings.TrimSpace(cfg.URL),
		Bypass:  cleanUpstreamBypass(cfg.Bypass),
	}
	if err := clean.Validate(); err != nil {
		return err
	}
	var parsed *url.URL
	if clean.Enabled {
		var err error
		parsed, err = url.Parse(clean.URL)
		if err != nil {
			return fmt.Errorf("上游代理地址无效: %w", err)
		}
		if err := checkUpstreamLoop(parsed, p.ListenAddr()); err != nil {
			return err
		}
	}
	p.upstream.set(clean, parsed)
	// The upstream endpoint is one of the self addresses the loop guard must
	// always reach directly, so a chain change refreshes the compiled rules.
	p.refreshTUNRules()
	return nil
}

// Upstream returns a detached copy for editors, config exports and status.
func (p *Proxy) Upstream() UpstreamConfig {
	cfg, _ := p.upstream.snapshot()
	return cfg
}

func cleanUpstreamBypass(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, v := range in {
		s := strings.ToLower(strings.TrimSpace(v))
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// checkUpstreamLoop refuses to chain to ourselves. A self-referencing upstream
// would make every request recurse through the same listener until the socket
// or goroutine budget is exhausted.
func checkUpstreamLoop(u *url.URL, listenAddr string) error {
	upHost, upPort, err := net.SplitHostPort(u.Host)
	if err != nil {
		return fmt.Errorf("上游代理地址无效: %w", err)
	}
	ownHost, ownPort, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return nil // ":0" or a non-address addr; cannot be a loop
	}
	if upPort == ownPort && isLoopbackHost(upHost) && isLoopbackHost(ownHost) {
		return fmt.Errorf("上游代理不能指向代理自身 %s", listenAddr)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	switch strings.ToLower(strings.Trim(host, "[]")) {
	case "", "0.0.0.0", "::", "localhost", "127.0.0.1", "::1":
		return true
	}
	return strings.HasPrefix(strings.ToLower(host), "127.")
}

// upstreamBypassed reports whether a destination must go DIRECT. It shares the
// MITM wildcard matcher so "*.example.com" means the same thing everywhere.
func (cfg UpstreamConfig) upstreamBypassed(authority string) bool {
	host := strings.ToLower(hostOnly(authority))
	for _, pattern := range cfg.Bypass {
		if mitmHostMatches(host, strings.ToLower(pattern)) {
			return true
		}
	}
	return false
}

// upstreamProxyURL is http.Transport's Proxy callback. Returning nil means
// DIRECT. net/http handles CONNECT and SOCKS5 itself for intercepted traffic;
// opaque tunnels and WebSocket handshakes use dialUpstream below.
func (p *Proxy) upstreamProxyURL(req *http.Request) (*url.URL, error) {
	cfg, u := p.upstream.snapshot()
	if !cfg.Enabled || u == nil {
		return nil, nil
	}
	host := req.URL.Host
	if host == "" {
		host = req.Host
	}
	if cfg.upstreamBypassed(host) {
		return nil, nil
	}
	return u, nil
}

// dialUpstream opens a connection to target through the configured chain. It
// is used by opaque CONNECT tunnels and WebSocket upgrades, which bypass
// http.Transport and would otherwise ignore the external proxy entirely.
func (p *Proxy) dialUpstream(target string) (net.Conn, error) {
	cfg, u := p.upstream.snapshot()
	if !cfg.Enabled || u == nil || cfg.upstreamBypassed(target) {
		return p.dialOutboundAddr(target, 8*time.Second)
	}
	switch strings.ToLower(u.Scheme) {
	case "socks5", "socks5h":
		d, err := proxy.FromURL(u, outboundForward{p: p, timeout: 8 * time.Second})
		if err != nil {
			return nil, fmt.Errorf("SOCKS5 上游初始化失败: %w", err)
		}
		conn, err := d.Dial("tcp", target)
		if err != nil {
			return nil, fmt.Errorf("SOCKS5 上游连接 %s 失败: %w", target, err)
		}
		return conn, nil
	default:
		conn, err := p.dialHTTPConnect(u, target)
		if err != nil {
			return nil, err
		}
		return conn, nil
	}
}

// dialHTTPConnect performs the CONNECT handshake an HTTP upstream expects.
// net/http's own transport does this for regular requests, but an opaque
// tunnel has no RoundTrip to hang it on.
func (p *Proxy) dialHTTPConnect(u *url.URL, target string) (net.Conn, error) {
	conn, err := p.dialOutboundAddr(u.Host, 8*time.Second)
	if err != nil {
		return nil, fmt.Errorf("上游代理 %s 不可达: %w", u.Host, err)
	}
	if err := conn.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		conn.Close()
		return nil, err
	}
	if u.Scheme == "https" {
		cfg := p.upstreamTLSConfig(false)
		cfg.ServerName = u.Hostname()
		if cert, ok := p.clientCertificateFor(u.Host); ok {
			// GetClientCertificate reads the request context, which a raw
			// CONNECT dial does not have. Set the pair explicitly here.
			cfg.GetClientCertificate = nil
			cfg.Certificates = []tls.Certificate{*cert}
		}
		tlsConn := tls.Client(conn, cfg)
		if err := tlsConn.Handshake(); err != nil {
			conn.Close()
			return nil, fmt.Errorf("上游代理 TLS 握手失败: %w", err)
		}
		conn = tlsConn
	}
	var req strings.Builder
	fmt.Fprintf(&req, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if u.User != nil {
		pass, _ := u.User.Password()
		token := base64.StdEncoding.EncodeToString([]byte(u.User.Username() + ":" + pass))
		fmt.Fprintf(&req, "Proxy-Authorization: Basic %s\r\n", token)
	}
	req.WriteString("\r\n")
	if _, err := conn.Write([]byte(req.String())); err != nil {
		conn.Close()
		return nil, fmt.Errorf("上游代理 CONNECT 写入失败: %w", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("上游代理 CONNECT 响应无效: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		conn.Close()
		return nil, fmt.Errorf("上游代理拒绝 CONNECT %s：%s", target, resp.Status)
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		conn.Close()
		return nil, err
	}
	if br.Buffered() > 0 {
		// Reuse the hijack-side helper: bytes read past the response header
		// belong to the first TLS record of the tunnel.
		return &bufferedConn{Conn: conn, r: br}, nil
	}
	return conn, nil
}

// ProbeUpstream checks TCP reachability of the external proxy and records the
// result for the working-status display. It deliberately does not send a
// request: a proxy may require credentials or a specific destination, and a
// failed probe must never be mistaken for a broken chain by the traffic path.
func (p *Proxy) ProbeUpstream() error {
	cfg, u := p.upstream.snapshot()
	if !cfg.Enabled || u == nil {
		p.upstream.record(nil)
		return nil
	}
	conn, err := p.dialOutboundAddr(u.Host, 2*time.Second)
	if err != nil {
		err = fmt.Errorf("上游 %s 不可达: %w", u.Host, err)
		p.upstream.record(err)
		return err
	}
	conn.Close()
	p.upstream.record(nil)
	return nil
}

// ProxyStatus is the aggregated working state of the local proxy and its
// external chain. GUI/CLI render it instead of calling several getters and
// drifting apart on out-of-band changes.
type ProxyStatus struct {
	Running       bool
	Addr          string
	ServeError    string
	Upstream      UpstreamConfig
	UpstreamState string // 直连 / 未检测 / 可达 / 不可达
	UpstreamError string
	PAC           bool
	// ClientCerts counts installed mTLS pairs; paths and keys never appear
	// in a status snapshot. ClientCertsMatched counts how often a pair was
	// actually selected for an upstream TLS connection.
	ClientCerts        int
	ClientCertsMatched uint64
	// WSFrameRules counts declarative WebSocket frame injection rules.
	WSFrameRules int
	// TUN is the global-capture device. TUNState uses the same four labels
	// on the CLI and in the GUI (关闭 / 未启动 / 运行中 / 异常).
	TUN      TUNConfig
	TUNState string
	TUNError string
	TUNStats TUNStats
	// TUNEgress is the physical interface self-initiated sockets are bound
	// to; it is the visible proof that the loop guard is installed.
	TUNEgress        string
	TUNInboundRules  int
	TUNOutboundRules int
	// Rule counters prove the ordered rule lists fire on real traffic.
	TUNRuleHits    uint64
	TUNRuleBlocks  uint64
	TUNRuleDirects uint64
}

// Status snapshots the live working state. It never performs network I/O.
func (p *Proxy) Status() ProxyStatus {
	cfg, _ := p.upstream.snapshot()
	_, pac := p.PACConfig()
	rt := p.TUNStatus()
	st := ProxyStatus{
		Running:            p.Running(),
		Addr:               p.ListenAddr(),
		Upstream:           cfg,
		UpstreamState:      "直连",
		PAC:                pac,
		ClientCerts:        len(p.ClientCerts()),
		ClientCertsMatched: p.clientCerts.matched.Load(),
		WSFrameRules:       len(p.WSFrameRules()),
		TUN:                p.TUN(),
		TUNState:           TUNStatusLabel(rt),
		TUNError:           rt.Error,
		TUNStats:           rt.Stats,
		TUNEgress:          rt.Egress,
		TUNInboundRules:    rt.InboundRules,
		TUNOutboundRules:   rt.OutboundRules,
		TUNRuleHits:        rt.RuleHits,
		TUNRuleBlocks:      rt.RuleBlocks,
		TUNRuleDirects:     rt.RuleDirects,
	}
	if err := p.ServeError(); err != nil {
		st.ServeError = err.Error()
	}
	if !cfg.Enabled {
		return st
	}
	checked, err := p.upstream.check()
	switch {
	case !checked:
		st.UpstreamState = "未检测"
	case err != nil:
		st.UpstreamState = "不可达"
		st.UpstreamError = err.Error()
	default:
		st.UpstreamState = "可达"
	}
	return st
}

// StateLabel names the listener state; the toolbar and CLI share it.
func (s ProxyStatus) StateLabel() string {
	if s.ServeError != "" {
		return "已断开"
	}
	if s.Running {
		return "监听中"
	}
	return "已暂停"
}
