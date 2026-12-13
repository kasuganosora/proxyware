package capture

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

// wsPreviewBytes bounds how much of each frame payload we retain as text.
// Frames are still forwarded byte-for-byte and in full.
const wsPreviewBytes = 256

func isWebSocketUpgrade(r *http.Request) bool {
	if !strings.EqualFold(strings.TrimSpace(r.Header.Get("Upgrade")), "websocket") {
		return false
	}
	return strings.Contains(strings.ToLower(r.Header.Get("Connection")), "upgrade")
}

// handleWebSocket forwards the upgrade handshake without stripping the
// hop-by-hop Upgrade/Connection headers (stripHopHeaders would break it) and
// then relays frames in both directions, recording each one on the session.
func (p *Proxy) handleWebSocket(w http.ResponseWriter, r *http.Request) {
	start := time.Now()

	// Rules and request breakpoints apply to the handshake as well. Give them
	// a clone with only end-to-end headers: hop-by-hop headers (Upgrade,
	// Connection and anything they name) must reach the upstream verbatim or
	// the upgrade would be silently rejected.
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.TransferEncoding = nil
	out.Header = r.Header.Clone()
	hop := r.Header.Clone()
	stripHopHeaders(out.Header)
	for k := range hop {
		if _, kept := out.Header[k]; kept {
			delete(hop, k)
		}
	}
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	if out.URL.Host == "" {
		out.URL.Host = r.Host
	}
	if out.Host == "" {
		out.Host = r.Host
	}

	rec := &Record{
		StartedAt:  start,
		Method:     r.Method,
		URL:        r.URL.String(),
		Host:       r.Host,
		Path:       r.URL.RequestURI(),
		Scheme:     "ws",
		Status:     "...",
		Proto:      "WebSocket",
		ReqHeaders: flattenHeaders(r.Header),
		Source:     "proxy",
	}
	id := p.Store.Add(rec)

	var hits []string
	var breakpoint string
	if p.Rules != nil {
		resp, names := p.Rules.Apply(out)
		hits = append(hits, names...)
		if resp != nil {
			p.writeWSRuleResponse(w, id, start, resp, hits)
			return
		}
	}
	if p.Breakpoints != nil {
		edit, action, name := p.Breakpoints.Intercept("request", id, out, nil, nil)
		if name != "" {
			breakpoint = name
			if action == BreakDrop {
				p.completeWSShortCircuit(id, start, 403, "请求已被断点丢弃", hits, name)
				http.Error(w, "请求已被断点丢弃", http.StatusForbidden)
				return
			}
			applyRequestEdit(out, edit)
		}
	}
	p.Store.Complete(id, func(x *Record) {
		x.RuleHits = append([]string(nil), hits...)
		x.Breakpoint = breakpoint
	})
	if out.URL.Scheme == "https" || out.URL.Scheme == "wss" {
		err := fmt.Errorf("WebSocket 握手被重定向到 TLS 目标（%s），暂不支持 wss 上游", out.URL.Scheme)
		p.failWebSocket(start, err, w, id)
		return
	}

	host := out.URL.Host
	if host == "" {
		host = out.Host
	}
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	// The WebSocket handshake writes directly to a socket, so it must use
	// the same external-proxy dial as opaque CONNECT tunnels.
	target, err := p.dialUpstream(host)
	if err != nil {
		p.failWebSocket(start, err, w, id)
		return
	}
	defer target.Close()

	// Forward the handshake verbatim. net/http's own request writer would
	// remove Upgrade/Connection, so the request line and headers are written
	// directly onto the upstream socket. `out` carries rule/breakpoint edits;
	// `hop` restores the untouched handshake headers.
	upstream := bufio.NewWriter(target)
	path := out.URL.RequestURI()
	if path == "" {
		path = "/"
	}
	fmt.Fprintf(upstream, "%s %s HTTP/1.1\r\n", out.Method, path)
	// Go's server moves Host out of Header into Request.Host; the upstream
	// websocket server still needs it on the wire.
	fmt.Fprintf(upstream, "Host: %s\r\n", out.Host)
	for k, values := range out.Header {
		for _, v := range values {
			fmt.Fprintf(upstream, "%s: %s\r\n", k, v)
		}
	}
	for k, values := range hop {
		for _, v := range values {
			fmt.Fprintf(upstream, "%s: %s\r\n", k, v)
		}
	}
	upstream.WriteString("\r\n")
	if err := upstream.Flush(); err != nil {
		p.failWebSocket(start, err, w, id)
		return
	}

	// Keep this reader: http.ReadResponse may prefetch bytes past the header
	// block when the upstream writes its 101 and first frame together. Reading
	// frames from `target` directly would drop those bytes on the floor.
	upstreamReader := bufio.NewReader(target)
	resp, err := http.ReadResponse(upstreamReader, r)
	if err != nil {
		p.failWebSocket(start, err, w, id)
		return
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		p.failWebSocket(start, fmt.Errorf("源站拒绝了 WebSocket 升级：%s", resp.Status), w, id)
		return
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		p.failWebSocket(start, fmt.Errorf("服务器不支持连接劫持"), w, id)
		return
	}
	client, rw, err := hj.Hijack()
	if err != nil {
		p.failWebSocket(start, err, nil, id)
		return
	}
	defer client.Close()

	clientWriter := bufio.NewWriter(client)
	fmt.Fprintf(clientWriter, "HTTP/1.1 %s\r\n", resp.Status)
	_ = resp.Header.Write(clientWriter)
	clientWriter.WriteString("\r\n")
	if err := clientWriter.Flush(); err != nil {
		p.failWebSocket(start, err, nil, id)
		return
	}

	p.Store.Complete(id, func(x *Record) {
		x.Status = "101"
		x.Reason = http.StatusText(http.StatusSwitchingProtocols)
		x.RespHeaders = flattenHeaders(resp.Header)
		x.Duration = time.Since(start)
	})

	// rw.Reader may already hold the first frame; bufferedConn puts those
	// bytes back in front of the TCP stream.
	down := &bufferedConn{Conn: client, r: rw.Reader}
	defer p.forgetWSInjections(id)
	// Rules with once=true fire at handshake time, before any peer frame can
	// race with them. The relays drain the queue and repeat the once=false
	// rules before each forwarded frame.
	p.queueWSInjections(id, r.Host)
	var seq atomic.Int64
	var bytesIn, bytesOut atomic.Int64
	// Both relays publish their downstream writer so InjectWSFrame can write
	// immediately on an idle socket instead of waiting for the next peer frame.
	srvOut := &wsFrameOutput{
		w:      &autoFlushWriter{Writer: clientWriter},
		masked: false, seq: &seq, total: &bytesIn,
	}
	cliOut := &wsFrameOutput{
		w: target, masked: true, seq: &seq, total: &bytesOut,
	}
	p.registerWSOutput(id, "server", srvOut)
	p.registerWSOutput(id, "client", cliOut)
	defer p.unregisterWSOutput(id, "server")
	defer p.unregisterWSOutput(id, "client")
	go func() {
		// Buffered writes must be flushed per frame, otherwise the client
		// would not see a message until the connection closed.
		p.relayWSFrames(upstreamReader, srvOut,
			"server", id, r.Host, out, &seq, &bytesIn)
		if tc, ok := target.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	p.relayWSFrames(down, cliOut, "client", id, r.Host, out, &seq, &bytesOut)
	if tc, ok := client.(*net.TCPConn); ok {
		_ = tc.CloseWrite()
	}
	p.Store.Complete(id, func(x *Record) {
		x.ReqSize = int(bytesOut.Load())
		x.RespSize = int(bytesIn.Load())
		x.Duration = time.Since(start)
	})
}

// relayWSFrames parses just enough of the framing to record a frame, then
// writes the exact original bytes downstream. Extensions such as
// permessage-deflate keep working: payloads are never reinterpreted or
// re-encoded, only a short preview is retained for the inspector.
func (p *Proxy) relayWSFrames(src io.Reader, out *wsFrameOutput, direction string, id int,
	host string, req *http.Request, seq *atomic.Int64, total *atomic.Int64) {
	br := bufio.NewReader(src)
	masked := direction == "client" // client->server frames must carry a mask
	for {
		p.repeatWSInjections(id, host, direction)
		for _, in := range p.takeWSInjections(id, direction) {
			frame, err := encodeWSFrame(in.opcode, in.payload, masked)
			if err != nil {
				continue
			}
			if err := out.writeFrame(func(w io.Writer) error {
				_, err := w.Write(frame)
				return err
			}); err != nil {
				return
			}
			total.Add(int64(len(frame)))
			p.publishWSFrame(id, direction, in.opcode, true, wsPreview(in.payload), true, len(in.payload), seq, total)
		}

		header := make([]byte, 2)
		if _, err := io.ReadFull(br, header); err != nil {
			return
		}
		fin := header[0]&0x80 != 0
		opcode := header[0] & 0x0f
		maskedFrame := header[1]&0x80 != 0
		length := uint64(header[1] & 0x7f)
		raw := append([]byte(nil), header...)
		readExtra := func(n int) ([]byte, bool) {
			b := make([]byte, n)
			if _, err := io.ReadFull(br, b); err != nil {
				return nil, false
			}
			raw = append(raw, b...)
			return b, true
		}
		switch length {
		case 126:
			b, ok := readExtra(2)
			if !ok {
				return
			}
			length = uint64(binary.BigEndian.Uint16(b))
		case 127:
			b, ok := readExtra(8)
			if !ok {
				return
			}
			length = binary.BigEndian.Uint64(b)
		}
		var mask [4]byte
		if maskedFrame {
			b, ok := readExtra(4)
			if !ok {
				return
			}
			copy(mask[:], b)
		}
		// Frames beyond the editing budget (and fragmented / control frames)
		// keep the streaming, byte-for-byte path: extensions such as
		// permessage-deflate stay intact because payloads are never decoded.
		if length > wsBreakMaxBytes || !fin || opcode < 1 || opcode > 2 || !p.Breakpoints.hasFrameRule() {
			// Hold the frame lock across header and payload: an injection
			// landing between the two Writes would corrupt the stream.
			if err := out.writeFrame(func(w io.Writer) error {
				return p.streamWSFrame(br, w, raw, mask, maskedFrame, length,
					direction, opcode, fin, id, seq, total)
			}); err != nil {
				return
			}
			continue
		}
		payload := make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			return
		}
		display := payload
		if maskedFrame {
			display = append([]byte(nil), payload...)
			for i := range display {
				display[i] ^= mask[i%4]
			}
		}
		edited, action, name := p.Breakpoints.InterceptFrame(id, req, display, direction, opcode)
		if action == BreakDrop {
			// Dropped frames never reach dst and are not recorded as traffic;
			// the breakpoint name on the session is the audit trail.
			p.Store.Complete(id, func(x *Record) { x.Breakpoint = name })
			continue
		}
		if name != "" {
			p.Store.Complete(id, func(x *Record) { x.Breakpoint = name })
		}
		wire := append(raw, payload...)
		if string(edited) != string(display) {
			// Re-encode with the direction's masking rule; the original mask
			// key is deliberately not reused for bytes the operator typed.
			frame, err := encodeWSFrame(opcode, edited, masked)
			if err == nil {
				wire = frame
			}
			display = edited
		}
		if err := out.writeFrame(func(w io.Writer) error {
			_, err := w.Write(wire)
			return err
		}); err != nil {
			return
		}
		total.Add(int64(len(wire)))
		p.publishWSFrame(id, direction, opcode, fin, wsPreview(display), false, len(display), seq, total)
	}
}

func wsPreview(b []byte) []byte {
	if len(b) > wsPreviewBytes {
		return b[:wsPreviewBytes]
	}
	return b
}

// streamWSFrame is the untouched fast path: the header bytes are written
// verbatim and the payload is copied without ever being held in memory.
func (p *Proxy) streamWSFrame(br *bufio.Reader, dst io.Writer, raw []byte, mask [4]byte,
	masked bool, length uint64, direction string, opcode uint8, fin bool, id int,
	seq *atomic.Int64, total *atomic.Int64) error {
	if _, err := dst.Write(raw); err != nil {
		return err
	}
	total.Add(int64(len(raw)))
	preview := &prefixCapture{limit: wsPreviewBytes}
	written, copyErr := io.CopyN(io.MultiWriter(dst, preview), br, int64(length))
	total.Add(written)
	display := preview.buf
	if masked {
		unmasked := make([]byte, len(display))
		for i := range unmasked {
			unmasked[i] = display[i] ^ mask[i%4]
		}
		display = unmasked
	}
	p.publishWSFrame(id, direction, opcode, fin, display, false, int(length), seq, total)
	return copyErr
}

// publishWSFrame updates the live session on every frame. A websocket can stay
// open for hours; settling only on close would leave the session list showing
// 0 B for the whole conversation.
func (p *Proxy) publishWSFrame(id int, direction string, opcode uint8, fin bool,
	display []byte, injected bool, fullLength int, seq *atomic.Int64, total *atomic.Int64) {
	bytesSoFar := int(total.Load())
	p.Store.Complete(id, func(x *Record) {
		x.Frames = append(x.Frames, Frame{
			Seq:       int(seq.Add(1)),
			At:        time.Now(),
			Direction: direction,
			Opcode:    opcode,
			Fin:       fin,
			Length:    fullLength,
			Payload:   sanitizeBody(display),
			Truncated: fullLength > wsPreviewBytes,
			Injected:  injected,
		})
		if direction == "client" {
			x.ReqSize = bytesSoFar
		} else {
			x.RespSize = bytesSoFar
		}
	})
}

// prefixCapture keeps at most limit bytes while still reporting the full
// write length, so io.CopyN sees a well-behaved writer.
type prefixCapture struct {
	buf   []byte
	limit int
}

// autoFlushWriter makes a buffered downstream writer safe for an interactive
// protocol: every write is visible to the client immediately.
type autoFlushWriter struct{ *bufio.Writer }

func (w *autoFlushWriter) Write(b []byte) (int, error) {
	n, err := w.Writer.Write(b)
	if err != nil {
		return n, err
	}
	return n, w.Writer.Flush()
}

func (p *prefixCapture) Write(b []byte) (int, error) {
	if left := p.limit - len(p.buf); left > 0 {
		n := len(b)
		if n > left {
			n = left
		}
		p.buf = append(p.buf, b[:n]...)
	}
	return len(b), nil
}

// writeWSRuleResponse serves a Block/Map Local response in place of the
// upgrade, so short-circuiting rules apply to WebSocket handshakes too.
func (p *Proxy) writeWSRuleResponse(w http.ResponseWriter, id int, start time.Time,
	resp *http.Response, hits []string) {
	defer resp.Body.Close()
	// Keep the same contract as the other three write-back paths: the client
	// sees the full body, the session keeps only a capped preview, and the
	// declared Content-Length survives copyHeaders.
	raw, trunc := readPreview(resp.Body, MaxBodyBytes)
	capture := previewBytes(raw, trunc, MaxBodyBytes)
	h := resp.Header.Clone()
	if resp.ContentLength >= 0 && h.Get("Content-Length") == "" {
		h.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	copyHeaders(w.Header(), h)
	w.WriteHeader(resp.StatusCode)
	forwarded, _ := io.Copy(w, io.MultiReader(bytes.NewReader(raw), resp.Body))
	p.completeWSShortCircuit(id, start, resp.StatusCode, string(capture), hits, "")
	p.Store.Complete(id, func(x *Record) {
		x.RespHeaders = flattenHeaders(h)
		x.RespRaw = append([]byte(nil), capture...)
		x.RespTrunc = trunc
		x.RespSize = int(forwarded)
	})
}

func (p *Proxy) completeWSShortCircuit(id int, start time.Time, status int,
	body string, hits []string, breakpoint string) {
	p.Store.Complete(id, func(x *Record) {
		x.Status = fmt.Sprintf("%d", status)
		x.Reason = http.StatusText(status)
		x.RespBody = sanitizeBody([]byte(body))
		x.RespSize = len(body)
		x.Duration = time.Since(start)
		x.RuleHits = append([]string(nil), hits...)
		x.Breakpoint = breakpoint
	})
}

func (p *Proxy) failWebSocket(start time.Time, err error, w http.ResponseWriter, id int) {
	if id > 0 {
		p.Store.Complete(id, func(x *Record) {
			x.Status = "ERR"
			x.Err = err.Error()
			x.RespBody = err.Error()
			x.Duration = time.Since(start)
		})
	}
	if w != nil {
		http.Error(w, "WebSocket 升级失败: "+err.Error(), http.StatusBadGateway)
	}
}
