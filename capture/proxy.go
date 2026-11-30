package capture

import (
	"bytes"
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

// Proxy is a small forward HTTP proxy. Plain HTTP is captured in full;
// HTTPS is passed through as an opaque CONNECT tunnel and recorded as a
// session (decrypting TLS would require installing a local CA, which is
// deliberately out of scope for this lite build).
type Proxy struct {
	Addr  string
	Store *Store

	mu      sync.Mutex
	ln      net.Listener
	srv     *http.Server
	running atomic.Bool

	transport *http.Transport
}

// NewProxy creates a proxy bound to addr (e.g. "127.0.0.1:8888" or ":0").
func NewProxy(addr string, store *Store) *Proxy {
	return &Proxy{
		Addr:  addr,
		Store: store,
		transport: &http.Transport{
			Proxy: nil, // never proxy our own upstream hop, avoids a loop
			DialContext: (&net.Dialer{
				Timeout:   8 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
			MaxIdleConns:          100,
			IdleConnTimeout:       30 * time.Second,
			TLSHandshakeTimeout:   8 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			DisableCompression:    true,
		},
	}
}

// Running reports whether the listener is up.
func (p *Proxy) Running() bool { return p.running.Load() }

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
	p.running.Store(true)
	// Capture srv locally: a later Start() overwrites p.srv, and reading the
	// field from this goroutine would then be an unsynchronised access.
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

// Stop closes the listener and active connections.
func (p *Proxy) Stop() error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.running.Load() {
		return nil
	}
	p.running.Store(false)
	err := p.srv.Close()
	p.ln = nil
	return err
}

func (p *Proxy) handle(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.handleTunnel(w, r)
		return
	}
	p.handleHTTP(w, r)
}

func (p *Proxy) handleHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	// readPreview keeps one extra byte as the truncation sentinel. Every byte
	// it returns must still be forwarded: a debugging proxy may cap what it
	// *records*, but never what the client and the origin actually exchange.
	reqPrefix, reqTrunc := readPreview(r.Body, MaxBodyBytes)
	reqCapture := previewBytes(reqPrefix, reqTrunc, MaxBodyBytes)
	reqFullSize := int(r.ContentLength)
	if reqFullSize < 0 {
		reqFullSize = len(reqPrefix) // chunked: only the observed prefix is known
	}

	rec := &Record{
		StartedAt:  start,
		Method:     r.Method,
		URL:        r.URL.String(),
		Host:       r.Host,
		Path:       r.URL.RequestURI(),
		Scheme:     r.URL.Scheme,
		Status:     "...",
		ReqHeaders: flattenHeaders(r.Header),
		ReqBody:    sanitizeBody(reqCapture),
		ReqRaw:     append([]byte(nil), reqCapture...),
		ReqTrunc:   reqTrunc,
		ReqSize:    reqFullSize,
		Source:     "proxy",
	}
	if rec.Path == "" {
		rec.Path = "/"
	}
	if rec.Host == "" {
		rec.Host = r.URL.Host
	}
	id := p.Store.Add(rec)

	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.TransferEncoding = nil
	out.Header = r.Header.Clone()
	stripHopHeaders(out.Header)
	if reqTrunc {
		// Replay the preview and then stream the untouched remainder upstream.
		out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(reqPrefix), r.Body))
		out.ContentLength = r.ContentLength
	} else {
		out.Body = io.NopCloser(bytes.NewReader(reqPrefix))
		out.ContentLength = int64(len(reqPrefix))
	}
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	if out.URL.Host == "" {
		out.URL.Host = r.Host
	}

	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		msg := err.Error()
		p.Store.Complete(id, func(x *Record) {
			x.Status = "ERR"
			x.Err = msg
			x.Duration = time.Since(start)
			x.RespBody = msg
			x.RespSize = len(msg)
		})
		http.Error(w, "上游请求失败: "+msg, http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	respPrefix, respTrunc := readPreview(resp.Body, MaxBodyBytes)
	respCapture := previewBytes(respPrefix, respTrunc, MaxBodyBytes)
	stripHopHeaders(resp.Header)
	copyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	var stream io.Reader = bytes.NewReader(respPrefix)
	if respTrunc {
		stream = io.MultiReader(bytes.NewReader(respPrefix), resp.Body)
	}
	forwarded, _ := io.Copy(w, stream)

	p.Store.Complete(id, func(x *Record) {
		x.Status = strconv.Itoa(resp.StatusCode)
		x.Reason = http.StatusText(resp.StatusCode)
		x.Duration = time.Since(start)
		x.RespHeaders = flattenHeaders(resp.Header)
		x.RespBody = sanitizeBody(respCapture)
		x.RespRaw = append([]byte(nil), respCapture...)
		x.RespTrunc = respTrunc
		x.RespSize = int(forwarded)
	})
}

func (p *Proxy) handleTunnel(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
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
	}
	id := p.Store.Add(rec)

	target, err := net.DialTimeout("tcp", r.Host, 8*time.Second)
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

	p.Store.Complete(id, func(x *Record) {
		x.Status = "TUNNEL"
		x.Reason = "HTTPS tunnel established"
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
