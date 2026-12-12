package capture

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// bufferedConn splices the bytes http.Server already buffered during hijack
// back into the TLS handshake. Without it the first ClientHello bytes would
// be lost and the intercepted handshake would hang.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(b []byte) (int, error) { return c.r.Read(b) }

// countingReader counts body bytes as http.Response.Write consumes them. The
// status line and headers are written by the standard library and must not be
// included in RespSize, which is a body byte count everywhere else.
type countingReader struct {
	r io.Reader
	n int
	f *os.File // optional spool target for a truncated body
}

func (c *countingReader) Read(b []byte) (int, error) {
	n, err := c.r.Read(b)
	if n > 0 && c.f != nil {
		_, _ = c.f.Write(b[:n])
	}
	c.n += n
	return n, err
}

// EnableMITM turns on TLS interception. dir holds the generated CA; the CA is
// never installed into the system trust store automatically.
func (p *Proxy) EnableMITM(dir string) error {
	ca, err := NewCertAuthority(dir)
	if err != nil {
		return err
	}
	p.mitmMu.Lock()
	p.ca = ca
	p.mitmEnabled = true
	p.mitmMu.Unlock()
	return nil
}

func (p *Proxy) DisableMITM() {
	p.mitmMu.Lock()
	p.mitmEnabled = false
	p.mitmMu.Unlock()
}

func (p *Proxy) MITMEnabled() bool {
	p.mitmMu.RLock()
	defer p.mitmMu.RUnlock()
	return p.mitmEnabled
}

func (p *Proxy) CA() *CertAuthority {
	p.mitmMu.RLock()
	defer p.mitmMu.RUnlock()
	return p.ca
}

// SetMITMHosts narrows interception. An empty allow list intercepts every
// CONNECT; bypass always wins, so certificate-pinned or banking hosts can be
// excluded without disabling decryption globally.
func (p *Proxy) SetMITMHosts(allow, bypass []string) {
	p.mitmMu.Lock()
	p.mitmHosts = append([]string(nil), lowerStrings(allow)...)
	p.mitmBypass = append([]string(nil), lowerStrings(bypass)...)
	p.mitmMu.Unlock()
}

// MITMHosts returns a detached copy of the interception allow/bypass lists.
// The GUI needs to read them before editing; without a getter the only way to
// surface the current scope was to keep a second, easily stale copy in the UI.
func (p *Proxy) MITMHosts() (allow, bypass []string) {
	p.mitmMu.RLock()
	defer p.mitmMu.RUnlock()
	return append([]string(nil), p.mitmHosts...),
		append([]string(nil), p.mitmBypass...)
}

func (p *Proxy) shouldMITM(authority string) bool {
	p.mitmMu.RLock()
	enabled, allow, bypass := p.mitmEnabled, p.mitmHosts, p.mitmBypass
	p.mitmMu.RUnlock()
	if !enabled {
		return false
	}
	host := strings.ToLower(hostOnly(authority))
	for _, b := range bypass {
		if mitmHostMatches(host, b) {
			return false
		}
	}
	if len(allow) == 0 {
		return true
	}
	for _, a := range allow {
		if mitmHostMatches(host, a) {
			return true
		}
	}
	return false
}

// mitmHostMatches keeps the long-standing substring behaviour for plain
// entries ("example" matches api.example.com) and adds the wildcard forms
// people actually configure in Proxyman/Charles: "*.example.com" for
// subdomains only, "api.*" for a prefix, and "*segment*" for a glob.
// Entries are already lowercased and trimmed by SetMITMHosts.
func mitmHostMatches(host, pattern string) bool {
	if pattern == "" {
		return false
	}
	if !strings.Contains(pattern, "*") {
		return strings.Contains(host, pattern)
	}
	anchoredStart := !strings.HasPrefix(pattern, "*")
	anchoredEnd := !strings.HasSuffix(pattern, "*")
	parts := strings.Split(pattern, "*")
	pos := 0
	for i, part := range parts {
		if part == "" {
			continue
		}
		if i == 0 && anchoredStart {
			if !strings.HasPrefix(host, part) {
				return false
			}
			pos = len(part)
			continue
		}
		idx := strings.Index(host[pos:], part)
		if idx < 0 {
			return false
		}
		pos += idx + len(part)
	}
	if anchoredEnd {
		last := ""
		for i := len(parts) - 1; i >= 0; i-- {
			if parts[i] != "" {
				last = parts[i]
				break
			}
		}
		if last != "" && !strings.HasSuffix(host, last) {
			return false
		}
	}
	return true
}

func lowerStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		out = append(out, strings.ToLower(strings.TrimSpace(s)))
	}
	return out
}

// handleMITM terminates TLS with the local CA and runs each decrypted request
// through the shared exchange pipeline. Every request becomes its own Record
// with MITM=true, so decrypted HTTPS is filterable, editable and replayable
// exactly like plain HTTP.
// handleMITM is the forward-proxy entry point: reply to CONNECT, then hand
// the hijacked socket to the same TLS terminator the TUN path uses, so an
// intercepted tunnel and an intercepted global-capture connection share one
// certificate, h2 and exchange pipeline.
func (p *Proxy) handleMITM(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "服务器不支持连接劫持", http.StatusInternalServerError)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		return
	}
	defer client.Close()
	if _, err := rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		return
	}
	if err := rw.Flush(); err != nil {
		return
	}
	p.serveMITMConn(client, rw.Reader, host, client.RemoteAddr().String(), "mitm")
}

// mitmTLSConfig signs certificates for the requested name, preferring SNI
// but falling back to the authority of the connection (an IP client that
// sends no SNI would otherwise get a certificate for the proxy's own address).
func (p *Proxy) mitmTLSConfig(host string) (*tls.Config, error) {
	p.mitmMu.RLock()
	ca := p.ca
	p.mitmMu.RUnlock()
	if ca == nil {
		return nil, fmt.Errorf("本地 CA 未启用")
	}
	cfg := ca.TLSConfig()
	cfg.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		name := hello.ServerName
		if name == "" {
			name = host
		}
		return ca.CertificateFor(name)
	}
	return cfg, nil
}

// serveMITMConn terminates TLS on an arbitrary net.Conn (a hijacked CONNECT
// socket or a TUN connection), then serves the decrypted requests through the
// normal exchange pipeline. source keeps the captured connection's origin,
// so is:tun does not lose every HTTPS session; pre is a reader that may
// already hold bytes of the ClientHello, spliced back via bufferedConn.
func (p *Proxy) serveMITMConn(raw net.Conn, pre *bufio.Reader, host, clientAddr, source string) {
	cfg, err := p.mitmTLSConfig(host)
	if err != nil {
		return
	}
	var client net.Conn = raw
	if pre != nil {
		client = &bufferedConn{Conn: raw, r: pre}
	}
	tlsConn := tls.Server(client, cfg)
	// A handshake that never completes must not pin a goroutine forever.
	_ = tlsConn.SetDeadline(time.Now().Add(15 * time.Second))
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	_ = tlsConn.SetDeadline(time.Time{})
	defer tlsConn.Close()

	if tlsConn.ConnectionState().NegotiatedProtocol == "h2" {
		p.serveHTTP2Conn(tlsConn, host, clientAddr, true, source)
		return
	}

	br := bufio.NewReader(tlsConn)
	writer := bufio.NewReadWriter(br, bufio.NewWriter(tlsConn))
	for {
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		requestURI := req.URL.RequestURI()
		if requestURI == "" {
			requestURI = "/"
		}
		absolute := "https://" + host + requestURI
		if u, parseErr := url.Parse(absolute); parseErr == nil {
			req.URL = u
		}
		req.RequestURI = ""
		req.Host = host

		ex, exErr := p.runExchange(req, exchangeMeta{
			Scheme:     "https",
			Proto:      "HTTP/1.1",
			MITM:       true,
			ClientAddr: clientAddr,
			Host:       host,
			Source:     source,
		})
		closeAfter := req.Close
		writeExchangeStreamResponse(writer, req, ex, exErr, &closeAfter, p)
		_ = writer.Flush()
		// A rule or breakpoint may short-circuit before the request body was
		// consumed. Drain it so the next request starts on a clean boundary.
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		if closeAfter {
			return
		}
	}
}

// writeExchangeStreamResponse serialises an exchange onto a raw client stream,
// either the intercepted TLS connection or a transparent TUN HTTP connection.
// http.Response.Write handles Content-Length, chunking and HEAD/204 rules for
// us; the only adjustments are forcing HTTP/1.1 on the wire (the upstream may
// have answered over h2) and counting the body bytes.
func writeExchangeStreamResponse(rw *bufio.ReadWriter, req *http.Request, ex *exchange, err error, closeAfter *bool, p *Proxy) {
	if err != nil || ex == nil || ex.dropped || ex.resp == nil {
		status := http.StatusBadGateway
		msg := "上游请求失败"
		if err != nil {
			msg += ": " + err.Error()
		} else {
			status = http.StatusForbidden
			msg = "请求已被断点丢弃"
		}
		resp := &http.Response{
			StatusCode: status, Status: fmt.Sprintf("%d %s", status, http.StatusText(status)),
			Proto: "HTTP/1.1", ProtoMajor: 1, ProtoMinor: 1,
			Header:        http.Header{"Content-Type": []string{"text/plain; charset=utf-8"}},
			Body:          io.NopCloser(strings.NewReader(msg)),
			ContentLength: int64(len(msg)),
			Close:         true,
		}
		_ = resp.Write(rw)
		*closeAfter = true
		return
	}

	resp := ex.resp
	defer resp.Body.Close()
	resp.Proto, resp.ProtoMajor, resp.ProtoMinor = "HTTP/1.1", 1, 1
	// Response.Write uses Request.Method to suppress a body on HEAD/1xx/204.
	resp.Request = req
	counter := &countingReader{r: resp.Body}
	if ex.trunc && p.SpoolDir() != "" {
		if f, spoolErr := os.CreateTemp(p.SpoolDir(), "proxyware-body-*.bin"); spoolErr == nil {
			counter.f = f
		}
	}
	resp.Body = io.NopCloser(counter)
	if resp.Close {
		*closeAfter = true
	}
	if writeErr := resp.Write(rw); writeErr != nil {
		*closeAfter = true
	}
	if counter.f != nil {
		_ = counter.f.Close()
		ex.bodyPath = counter.f.Name()
	}
	ex.finish(counter.n)
}
