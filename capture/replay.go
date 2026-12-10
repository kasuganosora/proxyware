package capture

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
	"unicode"
)

// ReplaySpec fully describes a request to send. It is the "specified request"
// entry point: callers are not limited to re-sending the currently selected
// session, and every part of the request can be replaced — method, absolute
// URL, headers and body. FromID is the session the spec was derived from (0
// when it was typed from scratch) and is kept on the resulting Record so the
// provenance of a replay is visible in the inspector.
type ReplaySpec struct {
	Method  string
	URL     string
	Host    string // optional Host-header override; empty = derive from URL
	Headers []Header
	Body    []byte
	FromID  int
}

// ReplaySpecFromRecord turns a captured session into an editable spec. body is
// passed separately so a host can substitute bytes edited in a hex inspector.
// The returned spec owns its slices.
func ReplaySpecFromRecord(r Record, body []byte) ReplaySpec {
	return ReplaySpec{
		Method:  r.Method,
		URL:     replayURL(r),
		Host:    r.Host,
		Headers: append([]Header(nil), r.ReqHeaders...),
		Body:    append([]byte(nil), body...),
		FromID:  r.ID,
	}
}

// Replay re-sends a captured plain-HTTP request and records the result as a
// NEW session with Source "replay". body replaces the original request body,
// which is what makes the HexView editor useful: edit the bytes, then replay.
//
// Undecrypted CONNECT sessions are rejected: there are no plaintext request
// bytes to replay. Enable MITM to capture them as editable sessions.
func (p *Proxy) Replay(r Record, body []byte) (int, error) {
	if r.Tunnel {
		return 0, fmt.Errorf("未解密的 CONNECT 隧道会话无法重放")
	}
	return p.ReplayCustom(ReplaySpecFromRecord(r, body))
}

// ReplayID replays one stored session by ID. This is the "specified request"
// path for callers that have no widget selection — a CLI flag, a script, or a
// keyboard shortcut that names #N directly.
// A nil body means "keep the captured request bytes" rather than "send an
// empty body": the context-menu replay used to drop POST/PUT payloads.
func (p *Proxy) ReplayID(id int, body []byte) (int, error) {
	r, ok := p.Store.Get(id)
	if !ok {
		return 0, fmt.Errorf("找不到会话 #%d", id)
	}
	if r.Tunnel {
		return 0, fmt.Errorf("未解密的 CONNECT 隧道会话无法重放")
	}
	if body == nil {
		body = r.RawBody(true)
	}
	return p.Replay(r, body)
}

// Validate checks a spec before any network I/O so the GUI can show a useful
// message instead of a failed request with a pending "..." row.
func (s ReplaySpec) Validate() error {
	method := strings.TrimSpace(s.Method)
	if method == "" {
		return fmt.Errorf("请求方法不能为空")
	}
	for _, r := range method {
		if r > 127 || (!unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '-' && r != '_') {
			return fmt.Errorf("请求方法 %q 含非法字符", method)
		}
	}
	u, err := url.Parse(strings.TrimSpace(s.URL))
	if err != nil || !u.IsAbs() || u.Host == "" {
		return fmt.Errorf("URL 必须是带主机的绝对地址（例如 http://host/path）")
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("仅支持 http/https URL，得到 %q", u.Scheme)
	}
	// A Host override becomes req.Host verbatim. Reject CR/LF and anything
	// that is not a bare authority, otherwise a crafted spec can inject
	// headers into the request line.
	// Validate the raw value, not strings.TrimSpace(s.Host): trimming first
	// would silently accept surrounding CR/LF/tabs in a value that is supposed
	// to be a bare authority.
	if host := s.Host; strings.TrimSpace(host) != "" {
		if strings.Contains(host, "://") || strings.ContainsAny(host, " \t\r\n/\\?#@") ||
			strings.IndexFunc(host, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return fmt.Errorf("Host 覆盖值 %q 不合法", s.Host)
		}
	}
	for _, h := range s.Headers {
		k := strings.TrimSpace(h.Key)
		if k == "" || strings.ContainsAny(k, " \t\r\n:") {
			return fmt.Errorf("请求头名称 %q 不合法", h.Key)
		}
		if strings.ContainsAny(h.Value, "\r\n") {
			return fmt.Errorf("请求头 %q 的值包含换行", k)
		}
	}
	return nil
}

// ReplayCustom sends an arbitrary specified request and records it as a new
// session. Without an external proxy the hop goes straight to the origin and
// does not re-enter the capture pipeline (which would duplicate sessions);
// with -upstream configured the same request travels through that chain.
// HTTPS specs are allowed: this is our own outbound TLS request, not an
// interception of someone else's CONNECT tunnel.
func (p *Proxy) ReplayCustom(spec ReplaySpec) (int, error) {
	if err := spec.Validate(); err != nil {
		return 0, err
	}
	method := strings.ToUpper(strings.TrimSpace(spec.Method))
	target := strings.TrimSpace(spec.URL)
	body := append([]byte(nil), spec.Body...)

	req, err := http.NewRequest(method, target, bytes.NewReader(body))
	if err != nil {
		return 0, fmt.Errorf("构造重放请求失败: %w", err)
	}
	for _, h := range spec.Headers {
		k := http.CanonicalHeaderKey(strings.TrimSpace(h.Key))
		if k == "Host" || k == "Content-Length" || isHopHeader(k) {
			continue
		}
		req.Header.Add(k, h.Value)
	}
	if strings.TrimSpace(spec.Host) != "" {
		req.Host = strings.TrimSpace(spec.Host)
	}

	u, _ := url.Parse(target)
	start := time.Now()
	// The wire gets the full body; the session keeps the same capped preview
	// as a captured request. Storing all bytes while setting ReqTrunc=true
	// would make the hex inspector and exports disagree with the size label.
	reqTrunc := len(body) > MaxBodyBytes
	capturedReq := previewBytes(body, reqTrunc, MaxBodyBytes)
	rec := &Record{
		StartedAt:  start,
		Method:     method,
		URL:        target,
		Host:       u.Host,
		Path:       u.RequestURI(),
		Scheme:     u.Scheme,
		Status:     "...",
		ReqHeaders: flattenHeaders(req.Header),
		ReqBody:    sanitizeBody(capturedReq),
		ReqRaw:     append([]byte(nil), capturedReq...),
		ReqTrunc:   reqTrunc,
		ReqSize:    len(body),
		Source:     "replay",
		ReplayOf:   spec.FromID,
	}
	id := p.Store.Add(rec)

	req, collector := withTiming(req, start)
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		msg := err.Error()
		p.Store.Complete(id, func(x *Record) {
			x.Status = "ERR"
			x.Err = msg
			x.RespBody = msg
			x.Duration = time.Since(start)
		})
		return id, fmt.Errorf("重放请求失败: %w", err)
	}
	defer resp.Body.Close()

	raw, trunc := readPreview(resp.Body, MaxBodyBytes)
	captured := previewBytes(raw, trunc, MaxBodyBytes)
	full := int(resp.ContentLength)
	if full < len(raw) {
		full = len(raw)
	}
	total := time.Since(start)
	p.Store.Complete(id, func(x *Record) {
		x.Status = fmt.Sprintf("%d", resp.StatusCode)
		x.Reason = http.StatusText(resp.StatusCode)
		x.Duration = total
		x.Timing = collector.snapshot(total)
		x.RespHeaders = flattenHeaders(resp.Header)
		x.RespBody = sanitizeBody(captured)
		x.RespRaw = append([]byte(nil), captured...)
		x.RespTrunc = trunc
		x.RespSize = full
	})
	return id, nil
}

func replayURL(r Record) string {
	if u, err := url.Parse(r.URL); err == nil && u.IsAbs() && u.Host != "" {
		return u.String()
	}
	scheme := r.Scheme
	if scheme == "" {
		scheme = "http"
	}
	host := r.Host
	if host == "" {
		host = "127.0.0.1"
	}
	path := r.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + host + path
}

func isHopHeader(k string) bool {
	for _, h := range hopByHop {
		if strings.EqualFold(k, h) {
			return true
		}
	}
	return false
}

// ReplayBatchOptions controls an advanced repeat: how many copies, how long
// to wait between launches and how many may be in flight at once. Proxyman's
// "Repeat Advanced" is the reference: a debugging proxy should also be able
// to reproduce timing-sensitive or intermittent failures.
type ReplayBatchOptions struct {
	Count       int
	Interval    time.Duration
	Concurrency int
}

const (
	maxReplayCount       = 100
	maxReplayConcurrency = 16
)

// Normalise clamps unset options to a single sequential attempt and rejects
// anything above the safety caps. It is exported so the GUI and CLI validate
// against exactly the same limits as the kernel instead of duplicating them.
func (o *ReplayBatchOptions) Normalise() error {
	if o.Count <= 0 {
		o.Count = 1
	}
	if o.Concurrency <= 0 {
		o.Concurrency = 1
	}
	if o.Count > maxReplayCount {
		return fmt.Errorf("回放次数 %d 超过上限 %d", o.Count, maxReplayCount)
	}
	if o.Concurrency > maxReplayConcurrency {
		return fmt.Errorf("并发数 %d 超过上限 %d", o.Concurrency, maxReplayConcurrency)
	}
	if o.Interval < 0 {
		o.Interval = 0
	}
	if o.Concurrency > o.Count {
		o.Concurrency = o.Count
	}
	return nil
}

// ReplayBatch sends the same specified request Count times. Each attempt is a
// normal ReplayCustom hop, so every session, body cap and provenance rule
// applies; the returned IDs are in launch order and may be accompanied by an
// error when one or more attempts failed.
func (p *Proxy) ReplayBatch(spec ReplaySpec, opt ReplayBatchOptions) ([]int, error) {
	if err := spec.Validate(); err != nil {
		return nil, err
	}
	if err := opt.Normalise(); err != nil {
		return nil, err
	}
	ids := make([]int, opt.Count)
	errs := make([]error, opt.Count)
	if opt.Concurrency == 1 {
		for i := 0; i < opt.Count; i++ {
			if i > 0 && opt.Interval > 0 {
				time.Sleep(opt.Interval)
			}
			ids[i], errs[i] = p.doReplayBatchAttempt(spec)
		}
	} else {
		// Pace on the launching goroutine, not inside each attempt. Sleeping
		// per goroutine would make every attempt wait in parallel, turning the
		// interval into one shared startup delay instead of a gap between
		// launches. The semaphore still bounds how many are in flight, so a
		// saturated pool delays later launches until a slot frees up.
		var wg sync.WaitGroup
		sem := make(chan struct{}, opt.Concurrency)
		for i := 0; i < opt.Count; i++ {
			if i > 0 && opt.Interval > 0 {
				time.Sleep(opt.Interval)
			}
			sem <- struct{}{}
			wg.Add(1)
			go func(i int) {
				defer wg.Done()
				defer func() { <-sem }()
				ids[i], errs[i] = p.doReplayBatchAttempt(spec)
			}(i)
		}
		wg.Wait()
	}
	out := make([]int, 0, opt.Count)
	var first error
	for i := range ids {
		if ids[i] > 0 {
			out = append(out, ids[i])
		}
		if errs[i] != nil && first == nil {
			first = errs[i]
		}
	}
	return out, first
}

func (p *Proxy) doReplayBatchAttempt(spec ReplaySpec) (int, error) {
	id, err := p.ReplayCustom(spec)
	if err != nil && id == 0 {
		return 0, err
	}
	// ReplayCustom records the failed attempt as an ERR session before
	// returning the error, so its ID is still a real result.
	return id, err
}
