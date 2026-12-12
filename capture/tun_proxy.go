package capture

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"net/url"
	"sync/atomic"
	"time"
)

// serveTUNStack is the accept loop for global capture. Every accepted
// connection is a TCP stream whose original destination is the connection's
// local address; the same rules, breakpoints, throttle, upstream chain and
// session store used by the forward proxy apply here.
func (p *Proxy) serveTUNStack(stack *tunStack) {
	for {
		conn, err := stack.Accept()
		if err != nil {
			return
		}
		if d, ok := conn.(interface{ IsDirect() bool }); ok && d.IsDirect() {
			// Inbound "direct": no classification, no decryption, no
			// rewrite. The tunnel is still recorded so the rule's effect is
			// visible in the session list and can be audited.
			go func() {
				defer conn.Close()
				p.relayTUN(conn, bufio.NewReader(conn), conn.LocalAddr().String(),
					conn.RemoteAddr().String(), "进站 direct 透传")
			}()
			continue
		}
		go p.serveTUNConn(conn)
	}
}

// serveTUNConn classifies the first bytes of a captured stream:
//
//   - TLS ClientHello + MITM enabled -> terminate with the local CA, then run
//     the decrypted requests through runExchange (the CONNECT path's own
//     terminator, so certificates and h2 behave identically).
//   - HTTP request line -> rewrite the origin-form request into absolute form
//     and feed the same exchange pipeline.
//   - anything else -> transparently relay to the real destination, honouring
//     the external proxy chain, and record the tunnel as a session.
func (p *Proxy) serveTUNConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	br := bufio.NewReader(conn)
	// Four bytes are enough to tell a TLS record from an HTTP method, and
	// waiting for a longer prefix would stall short non-HTTP protocols.
	head, err := br.Peek(4)
	if err != nil && len(head) == 0 {
		return
	}
	_ = conn.SetDeadline(time.Time{})

	target := conn.LocalAddr().String()
	clientAddr := conn.RemoteAddr().String()
	switch {
	case len(head) >= 2 && head[0] == 0x16 && head[1] == 0x03 && p.shouldMITM(target):
		p.serveMITMConn(conn, br, target, clientAddr, "tun")
	case tunHTTPMethod(head):
		p.serveTransparentHTTP(conn, br, target, clientAddr)
	default:
		p.relayTUN(conn, br, target, clientAddr, "TUN 透明透传")
	}
}

var tunMethods = []string{
	"GET ", "POST", "PUT ", "HEAD", "DELE", "OPTI", "PATC", "TRAC", "CONN",
}

func tunHTTPMethod(head []byte) bool {
	if len(head) < 4 {
		return false
	}
	for _, m := range tunMethods {
		if string(head[:4]) == m {
			return true
		}
	}
	return false
}

// serveTransparentHTTP turns an origin-form request into the absolute-form
// request the exchange pipeline expects. The Host header (or the captured
// destination when it is missing) becomes the authority, so rules that match
// a host behave exactly as they do for a forward-proxy client.
func (p *Proxy) serveTransparentHTTP(conn net.Conn, br *bufio.Reader, target, clientAddr string) {
	writer := bufio.NewReadWriter(br, bufio.NewWriter(conn))
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		authority := req.Host
		if authority == "" {
			authority = target
		}
		requestURI := req.URL.RequestURI()
		if requestURI == "" {
			requestURI = "/"
		}
		if u, parseErr := url.Parse("http://" + authority + requestURI); parseErr == nil {
			req.URL = u
		}
		req.RequestURI = ""
		req.Host = authority

		ex, exErr := p.runExchange(req, exchangeMeta{
			Scheme:     "http",
			Proto:      "HTTP/1.1",
			ClientAddr: clientAddr,
			Source:     "tun",
		})
		closeAfter := req.Close
		writeExchangeStreamResponse(writer, req, ex, exErr, &closeAfter, p)
		_ = writer.Flush()
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		if closeAfter {
			return
		}
	}
}

// relayTUN keeps non-HTTP (and non-decrypted TLS) traffic working: nothing is
// modified, the external chain is honoured, and the tunnel is visible in the
// session list with its byte counts instead of silently disappearing.
func (p *Proxy) relayTUN(conn net.Conn, br *bufio.Reader, target, clientAddr, reason string) {
	start := time.Now()
	rec := &Record{
		StartedAt:  start,
		Method:     "TUN",
		URL:        target,
		Host:       target,
		Path:       target,
		Scheme:     "tcp",
		Status:     "...",
		Tunnel:     true,
		Source:     "tun",
		ClientAddr: clientAddr,
	}
	id := p.Store.Add(rec)
	up, err := p.dialUpstream(target)
	if err != nil {
		p.Store.Complete(id, func(r *Record) {
			r.Status, r.Reason, r.Err = "0", "连接失败", err.Error()
			r.Duration = time.Since(start)
		})
		return
	}
	defer up.Close()
	// Match handleTunnel's status convention so the session list, status
	// filters and reports treat both tunnel kinds identically.
	p.Store.Complete(id, func(r *Record) {
		r.Status, r.Reason = "TUNNEL", reason
	})
	out := &tunCountingWriter{w: conn}
	in := &tunCountingWriter{w: up}
	upDone := make(chan struct{})
	go func() {
		_, _ = io.Copy(in, br)
		if tc, ok := up.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		close(upDone)
	}()
	_, _ = io.Copy(out, up)
	select {
	case <-upDone:
	case <-time.After(2 * time.Second):
	}
	p.Store.Complete(id, func(r *Record) {
		// Atomic counters: on the 2s bail-out the upload goroutine may still
		// be finishing, so the record must not race with its byte count.
		r.ReqSize = int(in.n.Load())
		r.RespSize = int(out.n.Load())
		r.Duration = time.Since(start)
	})
}

type tunCountingWriter struct {
	w io.Writer
	n atomic.Int64
}

func (w *tunCountingWriter) Write(b []byte) (int, error) {
	n, err := w.w.Write(b)
	w.n.Add(int64(n))
	return n, err
}

// TUNStatusLabel keeps the GUI and CLI from inventing their own wording for
// the four device states.
func TUNStatusLabel(st TUNRuntime) string {
	if st.Error != "" {
		return "异常"
	}
	if st.Running {
		return "运行中"
	}
	return st.State
}
