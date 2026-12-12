package capture

import (
	"bufio"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http2"
)

// prefaceTimeout bounds how long a brand-new connection may take to send the
// first bytes. Peeking happens off the accept loop, so a silent peer can no
// longer stall every other client for this long.
const prefaceTimeout = 5 * time.Second

type acceptResult struct {
	c   net.Conn
	err error
}

// h2DispatchListener peeks at the client preface before handing a connection
// to net/http. HTTP/2 prior-knowledge (h2c) connections are served by
// http2.Server instead of being parsed as a bogus HTTP/1 request line.
//
// net/http's Serve loop calls Accept() serially. Doing the (potentially
// blocking) Peek inside Accept() would create head-of-line blocking: one
// client that opens a socket and sends nothing stalls the whole proxy. A pump
// goroutine accepts raw connections and dispatches the peek concurrently;
// only HTTP/1 connections are queued for net/http.
type h2DispatchListener struct {
	net.Listener
	proxy   *Proxy
	ready   chan acceptResult
	done    chan struct{}
	mu      sync.Mutex
	pending map[net.Conn]struct{}
}

func newH2DispatchListener(ln net.Listener, p *Proxy) *h2DispatchListener {
	l := &h2DispatchListener{
		Listener: ln, proxy: p,
		ready:   make(chan acceptResult, 128),
		done:    make(chan struct{}),
		pending: make(map[net.Conn]struct{}),
	}
	go l.pump()
	return l
}

// track/untrack cover connections that net/http does not know about: those
// still being peeked and those served by http2.Server. Closing the listener
// must close them too, otherwise Stop() leaves live h2c streams behind.
func (l *h2DispatchListener) track(c net.Conn) {
	l.mu.Lock()
	select {
	case <-l.done:
		_ = c.Close()
	default:
		l.pending[c] = struct{}{}
	}
	l.mu.Unlock()
}

func (l *h2DispatchListener) untrack(c net.Conn) {
	l.mu.Lock()
	delete(l.pending, c)
	l.mu.Unlock()
}

func (l *h2DispatchListener) pump() {
	defer func() {
		close(l.done)
		l.mu.Lock()
		for c := range l.pending {
			_ = c.Close()
		}
		l.mu.Unlock()
	}()
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			// Deliver the terminal error so Serve() stops, then mark done.
			select {
			case l.ready <- acceptResult{err: err}:
			case <-l.done:
			}
			return
		}
		go l.dispatch(c)
	}
}

func (l *h2DispatchListener) dispatch(c net.Conn) {
	l.track(c)
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(prefaceTimeout))
	preface, peekErr := br.Peek(len(http2.ClientPreface))
	_ = c.SetReadDeadline(time.Time{})
	if peekErr == nil && string(preface) == http2.ClientPreface {
		// Serve h2c directly; http.Server must never see this connection.
		defer l.untrack(c)
		l.proxy.serveHTTP2Conn(&bufferedConn{Conn: c, r: br}, "", "", false, "proxy")
		return
	}
	// Ownership of an HTTP/1 connection moves to net/http once queued.
	l.untrack(c)
	select {
	case l.ready <- acceptResult{c: &bufferedConn{Conn: c, r: br}}:
	case <-l.done:
		_ = c.Close()
	}
}

func (l *h2DispatchListener) Accept() (net.Conn, error) {
	select {
	case res := <-l.ready:
		return res.c, res.err
	case <-l.done:
		return nil, net.ErrClosed
	}
}

// serveHTTP2Conn runs one HTTP/2 connection through the shared exchange
// pipeline. tlsTerminated distinguishes decrypted HTTPS (MITM) from cleartext
// h2c; defaultHost is the CONNECT authority, used when :authority is missing.
func (p *Proxy) serveHTTP2Conn(conn net.Conn, defaultHost, clientAddr string, tlsTerminated bool, source string) {
	defer conn.Close()
	scheme := "http"
	if tlsTerminated {
		scheme = "https"
	}
	srv := &http2.Server{}
	srv.ServeConn(conn, &http2.ServeConnOpts{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			host := r.Host
			if host == "" {
				host = defaultHost
			}
			if r.URL.Scheme == "" {
				r.URL.Scheme = scheme
			}
			if r.URL.Host == "" {
				r.URL.Host = host
			}
			r.Host = host
			ex, err := p.runExchange(r, exchangeMeta{
				Scheme:     scheme,
				Proto:      "HTTP/2.0",
				MITM:       tlsTerminated,
				ClientAddr: clientAddr,
				Host:       host,
				Source:     source,
			})
			p.writeH2ExchangeBack(w, ex, err)
		}),
	})
}

// Connection-specific headers are illegal in HTTP/2. The HTTP/1 writer can
// pass them through to net/http, but the h2 ResponseWriter would reject the
// whole stream if they leaked into the header set.
func h2ForbiddenHeader(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "connection", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade":
		return true
	}
	return false
}

func (p *Proxy) writeH2ExchangeBack(w http.ResponseWriter, ex *exchange, err error) {
	if err != nil {
		http.Error(w, "上游请求失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	if ex == nil || ex.dropped || ex.resp == nil {
		http.Error(w, "请求已被断点丢弃", http.StatusForbidden)
		return
	}
	defer ex.resp.Body.Close()
	for k, values := range ex.resp.Header {
		if h2ForbiddenHeader(k) {
			continue
		}
		for _, v := range values {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(ex.status)
	// HTTP/2 streams need flushing for interactive bodies; the h2 response
	// writer implements http.Flusher.
	if f, ok := w.(http.Flusher); ok {
		f.Flush()
	}
	forwarded, _ := ex.streamTo(w, ex.resp.Body, p)
	ex.finish(int(forwarded))
}
