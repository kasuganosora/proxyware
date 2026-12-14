package capture

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var hopByHop = []string{
	"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "TE", "Trailer", "Transfer-Encoding", "Upgrade",
}

// Proxy is a forward HTTP debugging proxy. Plain HTTP, decrypted HTTPS and h2
// traffic flow through one exchange pipeline in exchange.go, so rules,
// breakpoints and capture behave identically on those protocols. WebSocket
// handshakes share the same request-side rules and breakpoints, then switch to
// a dedicated bidirectional frame relay. CONNECT sessions that are not
// intercepted stay opaque tunnels, but their handshake still runs the tunnel
// subset of the rules (Block / Map Local / Map Remote) in rules.go.
type Proxy struct {
	Addr  string
	Store *Store

	// Rules and Breakpoints are always non-nil; a proxy with no configured
	// rules simply has an empty list. Keeping them public lets the GUI edit
	// the same objects the proxy goroutines read.
	Rules       *RuleSet
	Breakpoints *BreakpointManager
	// Scripts and Mocks share the exchange pipeline with Rules: they are
	// always non-nil so a proxy configured with none simply has empty lists.
	Scripts *ScriptManager
	Mocks   *MockSet

	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	running atomic.Bool

	// serveMu guards the last unexpected Serve() failure. A listener that
	// dies on its own produces no store notification, so the GUI polls this
	// on its per-frame layout hook instead of claiming "监听中" forever.
	serveMu  sync.RWMutex
	serveErr error

	// TLS interception state is guarded separately: it is read on every
	// CONNECT while the GUI may toggle the allow list.
	mitmMu      sync.RWMutex
	ca          *CertAuthority
	mitmEnabled bool
	mitmHosts   []string
	mitmBypass  []string

	spoolMu  sync.RWMutex
	spoolDir string

	// Live client-side network condition. Read once per exchange so the GUI
	// can toggle it while requests are in flight.
	throttleMu sync.RWMutex
	throttle   Throttle

	tools         toolState
	filterPresets filterPresetState
	clientCerts   clientCertState
	wsFrames      wsFrameState
	upstream      upstreamState
	// The TUN device is owned by StartTUN/StopTUN; the config is editable
	// independently from the GUI thread.
	tun tunState

	pacMu sync.RWMutex
	pac   *SystemProxyConfig

	transport *http.Transport
}

// NewProxy creates a proxy bound to addr (e.g. "127.0.0.1:8888" or ":0").
func NewProxy(addr string, store *Store) *Proxy {
	p := &Proxy{
		Addr:        addr,
		Store:       store,
		Rules:       NewRuleSet(),
		Breakpoints: NewBreakpointManager(),
		Scripts:     NewScriptManager(),
		Mocks:       NewMockSet(),
		tun:         tunState{runtime: TUNRuntime{State: "关闭"}},
		transport: &http.Transport{
			// The callback reads the live upstream state under a lock. A nil
			// result means DIRECT, so an unconfigured proxy can never loop
			// back into its own listener; SetUpstream rejects such a config.
			Proxy: nil, // replaced below: needs the constructed *Proxy
			// Every self-initiated dial goes through the loop guard. With a
			// TUN device active the socket is pinned to the physical egress
			// before connect, so our own traffic cannot be captured again.
			DialContext:           nil,
			MaxIdleConns:          100,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			DisableCompression:    true,
			// Let upstream HTTPS negotiate h2; the client side is served as
			// HTTP/1.1 on intercepted connections.
			ForceAttemptHTTP2: true,
		},
	}
	// The callback reads the live certificate set, so a running proxy can
	// install a pair without rebuilding the transport or its connection pool.
	p.transport.TLSClientConfig = p.upstreamTLSConfig(false)
	// A callback (not a reassigned field) keeps runtime changes race-free:
	// http.Transport reads Proxy concurrently with in-flight RoundTrips.
	p.transport.Proxy = p.upstreamProxyURL
	p.transport.DialContext = p.dialOutbound
	return p
}

// SetInsecureUpstream relaxes upstream certificate verification. It is useful
// when the origin itself uses a self-signed certificate. Changing a live
// transport would race with in-flight RoundTrips, so this is only allowed
// before Start().
func (p *Proxy) SetInsecureUpstream(skip bool) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running.Load() {
		return fmt.Errorf("代理已启动，无法修改上游 TLS 校验设置")
	}
	p.transport.TLSClientConfig = p.upstreamTLSConfig(skip)
	return nil
}

// Running reports whether the listener is up.
func (p *Proxy) Running() bool { return p.running.Load() }

// ServeError returns the last unexpected Serve() failure, or nil when the
// proxy was stopped deliberately (or has been restarted since).
func (p *Proxy) ServeError() error {
	p.serveMu.RLock()
	defer p.serveMu.RUnlock()
	return p.serveErr
}

// ListenAddr returns the actual bound address (useful when Addr ends in :0).
func (p *Proxy) ListenAddr() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.ln == nil {
		return p.Addr
	}
	return p.ln.Addr().String()
}

// Start opens the listener. It is safe to call more than once.
func (p *Proxy) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.running.Load() {
		return nil
	}
	ln, err := net.Listen("tcp", p.Addr)
	if err != nil {
		return fmt.Errorf("监听 %s 失败: %w", p.Addr, err)
	}
	p.ln = ln
	srv := &http.Server{
		Handler:           http.HandlerFunc(p.handle),
		ReadHeaderTimeout: 10 * time.Second,
	}
	p.srv = srv
	p.serveMu.Lock()
	p.serveErr = nil
	p.serveMu.Unlock()
	// Stop()/recordServeFailure() close the breakpoint manager to release
	// paused handlers. A restarted listener must be able to pause again.
	p.Breakpoints.Reopen()
	p.running.Store(true)
	// Capture srv locally: a later Start() overwrites p.srv, and reading the
	// field from this goroutine would then be an unsynchronised access.
	// The dispatch listener peels off h2c prior-knowledge connections before
	// net/http sees them.
	dispatch := newH2DispatchListener(ln, p)
	go func() {
		err := srv.Serve(dispatch)
		if err == nil || errors.Is(err, http.ErrServerClosed) {
			return
		}
		p.recordServeFailure(srv, err)
	}()
	return nil
}

// recordServeFailure publishes a Serve() exit that was not caused by Stop().
// A stale server (already replaced by Stop/Start) must not overwrite the
// current state, so the check and the state change share p.mu.
func (p *Proxy) recordServeFailure(srv *http.Server, err error) {
	p.mu.Lock()
	stale := p.srv != srv || !p.running.Load()
	if !stale {
		p.running.Store(false)
		p.ln = nil
		p.srv = nil
	}
	p.mu.Unlock()
	if stale {
		return
	}
	p.serveMu.Lock()
	p.serveErr = err
	p.serveMu.Unlock()
	fmt.Printf("代理监听异常退出：%v\n", err)
	// Match Stop(): release exchanges paused on a breakpoint so handlers do
	// not stay blocked until their timeout.
	p.Breakpoints.Close()
}

// Stop closes the listener and active connections.
func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running.Load() {
		return nil
	}
	p.running.Store(false)
	p.serveMu.Lock()
	p.serveErr = nil
	p.serveMu.Unlock()
	err := p.srv.Close()
	p.ln = nil
	// Release any exchange paused on a breakpoint; otherwise a stopped proxy
	// would leave handler goroutines blocked until their timeout.
	p.Breakpoints.Close()
	return err
}

// EnablePAC serves /proxy.pac on the proxy's own port, so an operator can
// point a browser at a PAC URL without standing up a second HTTP server.
func (p *Proxy) EnablePAC(c SystemProxyConfig) {
	p.pacMu.Lock()
	copy := c
	p.pac = &copy
	p.pacMu.Unlock()
}

func (p *Proxy) PACConfig() (SystemProxyConfig, bool) {
	p.pacMu.RLock()
	defer p.pacMu.RUnlock()
	if p.pac == nil {
		return SystemProxyConfig{}, false
	}
	return *p.pac, true
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	// Local control endpoints belong to the proxy itself, never to an origin.
	// Absolute-form forward-proxy requests, and origin-form requests naming a
	// real Host, must reach the exchange pipeline instead of being shadowed.
	local := !r.URL.IsAbs() && isLocalControlHost(r.Host)
	if local && r.Method == http.MethodGet && r.URL.Path == "/proxy.pac" {
		if c, ok := p.PACConfig(); ok {
			ServePAC(c)(w, r)
			return
		}
	}
	if local && IsOnboardingPath(r) {
		p.serveOnboarding(w, r)
		return
	}
	if r.Method == http.MethodConnect {
		if p.shouldMITM(r.Host) {
			p.handleMITM(w, r)
		} else {
			p.handleTunnel(w, r)
		}
		return
	}
	// WebSocket must bypass the exchange pipeline's response half: its Upgrade
	// and Connection headers are hop-by-hop and would be stripped, and its
	// body is a bidirectional frame stream rather than one response. The
	// handshake itself still runs the request-side rules and breakpoints.
	if isWebSocketUpgrade(r) {
		p.handleWebSocket(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	ex, err := p.runExchange(r, exchangeMeta{
		Scheme:     "http",
		Proto:      "HTTP/1.1",
		ClientAddr: r.RemoteAddr,
		Source:     "proxy",
	})
	p.writeExchangeBack(w, ex, err)
}

func (p *Proxy) handleTunnel(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	decision := p.Rules.ApplyTunnel(r)
	// Mocks and scripts can also short-circuit a CONNECT handshake. Otherwise
	// a tunnel would bypass both engines entirely until MITM is enabled.
	var scriptHits []string
	mockHit := ""
	if decision.Resp == nil {
		if resp, name := p.Mocks.ApplyTunnel(r); resp != nil {
			decision.Resp, mockHit = resp, name
			decision.Hits = append(decision.Hits, name)
		}
	}
	if decision.Resp == nil {
		if resp, hits := p.Scripts.ApplyTunnel(r); resp != nil {
			decision.Resp, scriptHits = resp, hits
			decision.Hits = append(decision.Hits, hits...)
		}
	}
	rec := &Record{
		StartedAt:  start,
		Method:     "CONNECT",
		URL:        r.Host,
		Host:       r.Host,
		Path:       r.Host,
		Scheme:     "https",
		Status:     "...",
		ReqHeaders: flattenHeaders(r.Header),
		Tunnel:     true,
		Source:     "proxy",
		RuleHits:   append([]string(nil), decision.Hits...),
		ScriptHits: append([]string(nil), scriptHits...),
		MockHit:    mockHit,
	}
	id := p.Store.Add(rec)

	if decision.Resp != nil {
		p.writeTunnelRuleResponse(id, start, decision.Resp, w)
		return
	}
	dialTarget := r.Host
	if decision.Target != "" {
		dialTarget = decision.Target
	}

	// Opaque tunnels bypass http.Transport, so they must explicitly honour
	// the external proxy (and its bypass list) instead of dialing directly.
	target, err := p.dialUpstream(dialTarget)
	if err != nil {
		p.failTunnel(id, start, err, w)
		return
	}
	defer target.Close()

	hj, ok := w.(http.Hijacker)
	if !ok {
		p.failTunnel(id, start, fmt.Errorf("服务器不支持连接劫持"), w)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		p.failTunnel(id, start, err, w)
		return
	}
	defer client.Close()

	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		p.failTunnel(id, start, err, nil)
		return
	}
	if err := rw.Flush(); err != nil {
		p.failTunnel(id, start, err, nil)
		return
	}

	tunnelReason := "HTTPS tunnel established"
	if decision.Target != "" {
		tunnelReason = "HTTPS tunnel mapped to " + decision.Target
	}
	if len(decision.Ignored) > 0 {
		tunnelReason += fmt.Sprintf(" · 忽略 %d 条改写规则", len(decision.Ignored))
	}
	p.Store.Complete(id, func(x *Record) {
		x.Status = "TUNNEL"
		x.Reason = tunnelReason
		x.Duration = time.Since(start)
	})

	// Bidirectional relay. The buffered reader must be the source for the
	// client->target direction: the first TLS bytes may already sit in rw.
	go func() {
		_, _ = io.Copy(target, rw)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	// A keep-alive tunnel can stay open for a long time. Report the running
	// byte count while it is alive instead of only settling on close, which
	// would leave the UI showing 0 B for the whole session.
	reporter := &tunnelReporter{dst: client, store: p.Store, id: id, start: start}
	_, _ = io.Copy(reporter, target)
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	p.Store.Complete(id, func(x *Record) {
		x.RespSize = int(reporter.total)
		x.Duration = time.Since(start)
	})
}

// tunnelReporter counts downstream bytes and publishes a throttled snapshot
// so the session list stays live during long CONNECT sessions.
type tunnelReporter struct {
	dst        net.Conn
	store      *Store
	id         int
	start      time.Time
	total      int64
	lastReport time.Time
}

func (r *tunnelReporter) Write(b []byte) (int, error) {
	n, err := r.dst.Write(b)
	r.total += int64(n)
	now := time.Now()
	if r.lastReport.IsZero() || now.Sub(r.lastReport) >= 100*time.Millisecond {
		r.lastReport = now
		r.store.Complete(r.id, func(x *Record) {
			x.RespSize = int(r.total)
			x.Duration = now.Sub(r.start)
		})
	}
	return n, err
}

// writeTunnelRuleResponse answers CONNECT with a rule's synthetic response
// before any TCP connection is opened. The client sees an ordinary HTTP status
// instead of a TLS handshake, so the session is recorded as a normal response
// (Tunnel=false): StatusLabel would otherwise force it back to "TUNNEL" and
// hide the 403. The full body goes to the client; only the preview is stored.
func (p *Proxy) writeTunnelRuleResponse(id int, start time.Time, resp *http.Response, w http.ResponseWriter) {
	defer resp.Body.Close()
	prefix, truncated := readPreview(resp.Body, MaxBodyBytes)
	copyHeaders(w.Header(), resp.Header)
	// syntheticResponse carries its length on ContentLength, not in Header.
	// Without this, a body larger than net/http's buffer would be chunked, so
	// a CONNECT client that reads by Content-Length would see an empty body
	// while the record claims the full size was sent.
	if resp.ContentLength >= 0 && w.Header().Get("Content-Length") == "" {
		w.Header().Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	w.WriteHeader(resp.StatusCode)
	forwarded, _ := io.Copy(w, io.MultiReader(bytes.NewReader(prefix), resp.Body))
	p.Store.Complete(id, func(x *Record) {
		x.Status = fmt.Sprintf("%d", resp.StatusCode)
		x.Reason = http.StatusText(resp.StatusCode)
		x.Duration = time.Since(start)
		x.Tunnel = false
		x.Proto = "HTTP/1.1"
		x.RespHeaders = flattenHeaders(resp.Header)
		x.RespBody = string(previewBytes(prefix, truncated, MaxBodyBytes))
		x.RespRaw = append([]byte(nil), previewBytes(prefix, truncated, MaxBodyBytes)...)
		x.RespTrunc = truncated
		x.RespSize = int(forwarded)
	})
}

func (p *Proxy) failTunnel(id int, start time.Time, err error, w http.ResponseWriter) {
	p.Store.Complete(id, func(x *Record) {
		x.Status = "ERR"
		x.Err = err.Error()
		x.Duration = time.Since(start)
	})
	if w != nil {
		http.Error(w, "隧道建立失败: "+err.Error(), http.StatusBadGateway)
	}
}

// readPreview buffers the capture preview. It reads limit+1 bytes so that a
// single extra byte can signal truncation; that byte is NOT discarded, because
// callers replay the whole slice back into the forwarded stream.
func readPreview(r io.Reader, limit int) ([]byte, bool) {
	if r == nil {
		return nil, false
	}
	b, _ := io.ReadAll(io.LimitReader(r, int64(limit)+1))
	return b, len(b) > limit
}

// previewBytes trims only the copy used for display/recording.
func previewBytes(b []byte, truncated bool, limit int) []byte {
	if truncated && len(b) > limit {
		return b[:limit]
	}
	return b
}

func stripHopHeaders(h http.Header) {
	for _, v := range h.Values("Connection") {
		for _, token := range strings.Split(v, ",") {
			token = strings.TrimSpace(token)
			if token != "" {
				h.Del(token)
			}
		}
	}
	for _, k := range hopByHop {
		h.Del(k)
	}
}

func copyHeaders(dst, src http.Header) {
	for k, values := range src {
		for _, v := range values {
			dst.Add(k, v)
		}
	}
}
