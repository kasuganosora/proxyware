package capture

import (
	"bytes"
	"io"
	"net/http"
	"strconv"
	"time"
)

// exchangeMeta describes the downstream connection a request arrived on.
// Plain forward-proxy requests and decrypted TLS/HTTP2 requests share one
// pipeline, so everything that differs lives here instead of being branched
// inside every feature (rules, breakpoints, capture, replay).
type exchangeMeta struct {
	Scheme     string // "http" | "https"; empty = derive from the URL
	Proto      string // "HTTP/1.1" | "HTTP/2.0" | "WebSocket"
	MITM       bool
	ClientAddr string
	Source     string
	Host       string // authority override for requests read off a CONNECT tunnel
}

// exchange carries state between the two halves of the pipeline. runExchange
// stops just before bytes are written downstream: the caller owns writing
// resp.Body (an http.ResponseWriter, an http.Response.Write on a TLS conn, or
// an h2 stream) and must call finish() with the forwarded byte count.
type exchange struct {
	id          int
	start       time.Time
	store       *Store
	resp        *http.Response
	status      int
	respHeaders []Header
	prefix      []byte
	trunc       bool
	ruleHits    []string
	scriptHits  []string
	// scriptResponse holds the onResponse hooks paired with hooks that
	// already fired on the request half of this exchange.
	scriptResponse []ScriptRule
	mockHit        string
	tools          []string
	breakpoint     string
	// reqTrunc is set when the live request body exceeded the capture
	// preview; scripts must not rewrite a body they cannot see in full.
	reqTrunc bool
	// dropped is set when a breakpoint discarded the exchange. resp is nil in
	// that case and the caller must not try to write a body.
	dropped bool
	// localResponse marks a response synthesised by a rule (Block/Map Local)
	// rather than one that came from an upstream RoundTrip.
	localResponse bool
	// bodyPath is set when a truncated response was also spooled to disk.
	bodyPath string
	// timing is the upstream httptrace collector; nil for short-circuited
	// (rule/breakpoint) exchanges that never made a real upstream hop.
	timing *timingCollector
}

// runExchange reads the request preview, inserts the pending Record, applies
// the request-side features, performs the upstream round trip and applies the
// response-side features. An error means the upstream hop failed; the Record
// has already been completed with ERR and the caller should send a 502.
func (p *Proxy) runExchange(req *http.Request, meta exchangeMeta) (ex *exchange, err error) {
	start := time.Now()
	reqPrefix, reqTrunc := readPreview(req.Body, MaxBodyBytes)
	reqCapture := previewBytes(reqPrefix, reqTrunc, MaxBodyBytes)
	reqFullSize := int(req.ContentLength)
	if reqFullSize < 0 {
		reqFullSize = len(reqPrefix) // chunked: only the observed prefix is known
	}

	host := req.Host
	if host == "" {
		host = req.URL.Host
	}
	if meta.Host != "" {
		host = meta.Host
	}
	scheme := meta.Scheme
	if scheme == "" {
		scheme = req.URL.Scheme
	}
	if scheme == "" {
		scheme = "http"
	}
	proto := meta.Proto
	if proto == "" {
		proto = "HTTP/1.1"
	}
	source := meta.Source
	if source == "" {
		source = "proxy"
	}
	path := req.URL.RequestURI()
	if path == "" {
		path = "/"
	}

	rec := &Record{
		StartedAt:  start,
		Method:     req.Method,
		URL:        req.URL.String(),
		Host:       host,
		Path:       path,
		Scheme:     scheme,
		Proto:      proto,
		MITM:       meta.MITM,
		ClientAddr: meta.ClientAddr,
		Status:     "...",
		ReqHeaders: flattenHeaders(req.Header),
		ReqBody:    sanitizeBody(reqCapture),
		ReqRaw:     append([]byte(nil), reqCapture...),
		ReqTrunc:   reqTrunc,
		ReqSize:    reqFullSize,
		Source:     source,
		RuleHits:   nil,
		Breakpoint: "",
	}
	id := p.Store.Add(rec)
	ex = &exchange{id: id, start: start, store: p.Store, reqTrunc: reqTrunc}
	// A defer covers every exit (real upstream hop, rule-synthesised reply,
	// dropped breakpoint and upstream failure), so the network condition is
	// applied exactly once and on the same path as the write-back.
	defer func() {
		if !ex.dropped {
			p.applyThrottle(ex)
		}
	}()

	out := req.Clone(req.Context())
	out.RequestURI = ""
	out.TransferEncoding = nil
	out.Header = req.Header.Clone()
	stripHopHeaders(out.Header)
	// Replay the preview and then stream the untouched remainder upstream. A
	// debugging proxy may cap what it *records*, never what it forwards.
	if reqTrunc {
		out.Body = io.NopCloser(io.MultiReader(bytes.NewReader(reqPrefix), req.Body))
		out.ContentLength = req.ContentLength
	} else {
		out.Body = io.NopCloser(bytes.NewReader(reqPrefix))
		out.ContentLength = int64(len(reqPrefix))
	}
	if out.URL.Scheme == "" {
		out.URL.Scheme = scheme
	}
	if out.URL.Host == "" {
		out.URL.Host = host
	}

	// Request-side features may replace the outbound request, synthesise a
	// response (Block / Map Local) or drop the exchange (breakpoint).
	if short := p.applyRequestFeatures(ex, out, reqCapture); short != nil {
		if short.drop {
			ex.dropped = true
			return ex, nil
		}
		ex.installLocalResponse(short.resp)
		return ex, nil
	}

	// Attach the phase trace only to a real upstream hop: rule responses and
	// dropped exchanges must not report invented DNS/TCP/TLS timings.
	var collector *timingCollector
	out, collector = withTiming(out, start)
	// The TLS handshake needs the destination host to pick the right client
	// certificate; the RoundTrip context is what crypto/tls exposes there.
	out = out.WithContext(withClientCertHost(out.Context(), out.URL.Host))
	ex.timing = collector
	resp, err := p.transport.RoundTrip(out)
	if err != nil {
		msg := err.Error()
		p.Store.Complete(id, func(x *Record) {
			x.Status = "ERR"
			x.Err = msg
			x.Duration = time.Since(start)
			x.RespBody = msg
			x.RespSize = len(msg)
			x.RuleHits = append([]string(nil), ex.ruleHits...)
			x.ScriptHits = append([]string(nil), ex.scriptHits...)
			x.MockHit = ex.mockHit
			x.Tools = append([]string(nil), ex.tools...)
			x.Breakpoint = ex.breakpoint
		})
		return ex, err
	}

	// Response-side features can edit status/headers/body or drop the reply.
	if short := p.applyResponseFeatures(ex, out, resp); short != nil {
		if short.drop {
			_ = resp.Body.Close()
			ex.dropped = true
			return ex, nil
		}
		_ = resp.Body.Close()
		ex.installLocalResponse(short.resp)
		return ex, nil
	}

	respPrefix, respTrunc := readPreview(resp.Body, MaxBodyBytes)
	respCapture := previewBytes(respPrefix, respTrunc, MaxBodyBytes)
	stripHopHeaders(resp.Header)
	// Forward the *untrimmed* prefix: previewBytes drops the sentinel byte
	// only from the recorded copy, never from the wire stream.
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(respPrefix), resp.Body))
	ex.resp = resp
	ex.status = resp.StatusCode
	ex.respHeaders = flattenHeaders(resp.Header)
	ex.prefix = respCapture
	ex.trunc = respTrunc
	return ex, nil
}

// installLocalResponse wraps a rule-synthesised response so it travels the
// same write-back path as a real upstream response.
func (e *exchange) installLocalResponse(resp *http.Response) {
	if resp == nil {
		return
	}
	original := resp.Body
	raw, trunc := readPreview(original, MaxBodyBytes)
	capture := previewBytes(raw, trunc, MaxBodyBytes)
	stripHopHeaders(resp.Header)
	// Replay the whole preview (including its sentinel byte) and then the
	// unread remainder. Replacing Body with just `raw` silently truncated
	// rule bodies larger than MaxBodyBytes+1: a chunked reply ended cleanly,
	// so the client saw a short body with no error at all.
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), original))
	if resp.ContentLength < 0 && !trunc {
		resp.ContentLength = int64(len(raw))
	}
	if resp.ContentLength >= 0 && resp.Header.Get("Content-Length") == "" {
		resp.Header.Set("Content-Length", strconv.FormatInt(resp.ContentLength, 10))
	}
	resp.TransferEncoding = nil
	e.localResponse = true
	e.resp = resp
	e.status = resp.StatusCode
	e.respHeaders = flattenHeaders(resp.Header)
	e.prefix = capture
	e.trunc = trunc
}

// finish completes the Record after the caller has written the response body.
func (e *exchange) finish(forwarded int) {
	total := time.Since(e.start)
	var timing *Timing
	if e.timing != nil {
		timing = e.timing.snapshot(total)
	}
	e.store.Complete(e.id, func(x *Record) {
		x.Status = strconv.Itoa(e.status)
		x.Reason = http.StatusText(e.status)
		x.Duration = total
		x.Timing = timing
		x.RespHeaders = append([]Header(nil), e.respHeaders...)
		x.RespBody = sanitizeBody(e.prefix)
		x.RespRaw = append([]byte(nil), e.prefix...)
		x.RespTrunc = e.trunc
		x.RespSize = forwarded
		x.RuleHits = append([]string(nil), e.ruleHits...)
		x.ScriptHits = append([]string(nil), e.scriptHits...)
		x.MockHit = e.mockHit
		x.Tools = append([]string(nil), e.tools...)
		x.Breakpoint = e.breakpoint
		x.BodyPath = e.bodyPath
	})
}

// writeExchangeBack writes an exchange to a standard http.ResponseWriter.
// It is the plain-HTTP half of the shared pipeline.
func (p *Proxy) writeExchangeBack(w http.ResponseWriter, ex *exchange, err error) {
	if err != nil {
		http.Error(w, "上游请求失败: "+err.Error(), http.StatusBadGateway)
		return
	}
	if ex.dropped || ex.resp == nil {
		http.Error(w, "请求已被断点丢弃", http.StatusForbidden)
		return
	}
	defer ex.resp.Body.Close()
	copyHeaders(w.Header(), ex.resp.Header)
	w.WriteHeader(ex.status)
	forwarded, _ := ex.streamTo(w, ex.resp.Body, p)
	ex.finish(int(forwarded))
}
