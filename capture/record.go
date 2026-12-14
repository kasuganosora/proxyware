package capture

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// MaxBodyBytes caps how much of a request/response body we retain. A proxy
// that keeps entire bodies in memory stops being a debugging tool and starts
// being a memory leak.
const MaxBodyBytes = 16 * 1024

// Header is one HTTP header line, kept as an ordered pair for display.
type Header struct {
	Key   string
	Value string
}

// Record is a single transaction observed by the proxy. It is inserted as
// soon as the request arrives (Status "...") and completed once the upstream
// responds, which is what makes the UI feel live.
type Record struct {
	ID          int
	StartedAt   time.Time
	Method      string
	URL         string
	Host        string
	Path        string
	Scheme      string
	Status      string
	Reason      string
	Duration    time.Duration
	ReqSize     int
	RespSize    int
	ReqHeaders  []Header
	RespHeaders []Header
	ReqBody     string
	RespBody    string
	// ReqRaw/RespRaw keep the captured bytes verbatim for the hex inspector.
	// They are a capped preview (MaxBodyBytes) even though the proxy forwards
	// the full stream, so a trailing "+" in the size label also applies here.
	ReqRaw    []byte
	RespRaw   []byte
	ReqTrunc  bool
	RespTrunc bool
	Tunnel    bool
	Source    string
	// ReplayOf is the ID of the session a replay was derived from. Zero for
	// ordinary captured traffic and for replays typed from scratch.
	ReplayOf int
	Err      string

	// Proto is the application protocol observed on the wire. Plain forward
	// proxy requests are HTTP/1.1; decrypted TLS, h2/h2c and upgraded
	// WebSocket connections fill in their own value. It is deliberately a
	// string rather than an enum so exported sessions stay forward-compatible.
	Proto string
	// MITM marks a session decrypted with the local CA. A CONNECT that was
	// passed through keeps Tunnel=true and MITM=false; MITM sessions carry
	// real request/response bodies and are replayable.
	MITM bool
	// ClientAddr is the downstream peer, useful when several clients share
	// one proxy port.
	ClientAddr string
	// RuleHits lists the names of rules that fired on this exchange, in the
	// order they were applied.
	RuleHits []string
	// ScriptHits lists JS script hooks that ran, and MockHit names the
	// declarative mock that synthesised the response. Keeping them separate
	// from RuleHits makes it obvious which layer changed a session.
	ScriptHits []string
	MockHit    string
	// Breakpoint names the breakpoint that paused this exchange, if any.
	Breakpoint string
	// Tools lists the one-click network tools (无缓存 / 屏蔽 Cookie) that
	// modified this exchange, in the order they were applied.
	Tools []string
	// Note / Tags are user annotations persisted with the session.
	Note string
	Tags []string
	// Pinned protects a session from 清空 and from the max-sessions eviction,
	// the way Proxyman's pinned rows stay visible while new traffic flows in.
	// An explicit Delete still removes it.
	Pinned bool
	// Frames holds WebSocket frames observed on an upgraded connection.
	// Injected frames (from a rule or the injection API) are marked so the
	// inspector can tell synthesised traffic from what a peer actually sent.
	Frames []Frame
	// BodyPath points at a spooled full body when the in-memory preview was
	// capped. Empty means the whole body fit in ReqRaw/RespRaw.
	BodyPath string
	// Timing is the real httptrace phase breakdown of the upstream hop. Nil
	// for tunnels, rule-synthesised responses and older imports.
	Timing *Timing
}

// Frame is one WebSocket frame seen on either direction of an upgraded
// connection. Payload is a capped preview; Length is the full frame payload
// length from the wire header.
type Frame struct {
	Seq       int
	At        time.Time
	Direction string // "client" | "server"
	Opcode    byte
	Fin       bool
	Length    int
	Payload   string
	Truncated bool
	Injected  bool // frame synthesised by a rule or the injection API
}

// ProtocolLabel returns Proto with a stable fallback for older imports.
func (r *Record) ProtocolLabel() string {
	if r.Proto != "" {
		return r.Proto
	}
	if r.Tunnel {
		return "HTTPS/CONNECT"
	}
	return "HTTP/1.1"
}

// RawBody returns a detached copy of the captured request or response bytes.
func (r *Record) RawBody(request bool) []byte {
	if request {
		return append([]byte(nil), r.ReqRaw...)
	}
	return append([]byte(nil), r.RespRaw...)
}

// StatusLabel is the compact status shown in the session table.
func (r *Record) StatusLabel() string {
	if r.Tunnel && r.Status != "ERR" {
		if r.Status == "..." {
			return "..."
		}
		return "TUNNEL"
	}
	if r.Status == "ERR" {
		return "ERR"
	}
	if r.Reason != "" && r.Status != "..." {
		return r.Status + " " + r.Reason
	}
	return r.Status
}

// DurationLabel formats latency the way proxy tools do: sub-second in ms.
func (r *Record) DurationLabel() string {
	if r.Status == "..." {
		return "..."
	}
	ms := float64(r.Duration.Microseconds()) / 1000
	if ms < 10 {
		return fmt.Sprintf("%.1f ms", ms)
	}
	if ms < 1000 {
		return fmt.Sprintf("%.0f ms", ms)
	}
	return fmt.Sprintf("%.2f s", ms/1000)
}

// SizeLabel renders the response size with a sensible unit. A trailing "+"
// means the body was capped at MaxBodyBytes.
func (r *Record) SizeLabel() string {
	n := r.RespSize
	suffix := ""
	if r.RespTrunc {
		suffix = "+"
	}
	if n < 1024 {
		return strconv.Itoa(n) + " B" + suffix
	}
	return fmt.Sprintf("%.1f KB%s", float64(n)/1024, suffix)
}

// CodeLabel is the compact status used in the session table. Reason phrases
// live in the inspector instead of eating column width.
func (r *Record) CodeLabel() string {
	if r.Err != "" {
		return "ERR"
	}
	if r.Tunnel && r.Status != "..." {
		return "TUNNEL"
	}
	return r.Status
}

// ShortSizeLabel keeps the Size column narrow enough for a 2x DPI frame.
func (r *Record) ShortSizeLabel() string {
	n := r.RespSize
	suffix := ""
	if r.RespTrunc {
		suffix = "+"
	}
	if n < 1024 {
		return fmt.Sprintf("%dB%s", n, suffix)
	}
	return fmt.Sprintf("%.0fK%s", float64(n)/1024, suffix)
}

// Target is the display target: a CONNECT session has no path of its own.
func (r *Record) Target() string {
	if r.Tunnel {
		return r.Host
	}
	return r.Host + r.Path
}

// PathLabel keeps the Path column meaningful for tunnel sessions.
func (r *Record) PathLabel() string {
	if r.Tunnel {
		return "(CONNECT)"
	}
	return r.Path
}

// SchemeLabel is the short transport tag shown in the inspector header.
func (r *Record) SchemeLabel() string {
	if r.Tunnel {
		return "HTTPS/CONNECT"
	}
	if r.Scheme == "" || strings.EqualFold(r.Scheme, "http") {
		return "HTTP"
	}
	return strings.ToUpper(r.Scheme)
}

// ContentTypeLabel returns the response Content-Type, falling back to the
// request header for record sets that only captured one side (imports,
// paused exchanges). An empty string means no content type was observed.
func (r *Record) ContentTypeLabel() string {
	for _, h := range r.RespHeaders {
		if strings.EqualFold(h.Key, "Content-Type") {
			return h.Value
		}
	}
	for _, h := range r.ReqHeaders {
		if strings.EqualFold(h.Key, "Content-Type") {
			return h.Value
		}
	}
	return ""
}

// FilterText is the haystack used by the search box. It deliberately includes
// annotations and protocol metadata: a tag added in the inspector should be
// findable by typing it, not only through a structured key.
func (r *Record) FilterText() string {
	return strings.ToLower(strings.Join([]string{
		r.Method, r.Host, r.Path, r.URL, r.Status, r.Reason, r.Scheme, r.Source,
		r.ReplayLabel(), r.ProtocolLabel(), r.ContentTypeLabel(),
		r.Note, strings.Join(r.Tags, " "), strings.Join(r.RuleHits, " "),
		strings.Join(r.Tools, " "), r.Breakpoint, r.ClientAddr, pinnedLabel(r.Pinned),
		headerText(r.ReqHeaders), headerText(r.RespHeaders),
	}, " "))
}

// headerText renders headers as "Key: Value" lines. The same representation
// is used by the free-text haystack and the header:/cookie: filter keys, so a
// value visible in the inspector is always findable by typing it.
func headerText(hs []Header) string {
	parts := make([]string, 0, len(hs))
	for _, h := range hs {
		parts = append(parts, h.Key+": "+h.Value)
	}
	return strings.Join(parts, " ")
}

func cookieText(r *Record) string {
	var out []string
	for _, hs := range [][]Header{r.ReqHeaders, r.RespHeaders} {
		for _, h := range hs {
			if strings.EqualFold(h.Key, "Cookie") || strings.EqualFold(h.Key, "Set-Cookie") {
				out = append(out, h.Key+": "+h.Value)
			}
		}
	}
	return strings.Join(out, " ")
}

func pinnedLabel(pinned bool) string {
	if pinned {
		return "置顶 pinned"
	}
	return ""
}

// ReplayLabel marks a replayed session with the request it came from, so the
// inspector can show provenance and the search box can find "回放 #3".
func (r *Record) ReplayLabel() string {
	if r.ReplayOf <= 0 {
		return ""
	}
	return fmt.Sprintf("回放 #%d", r.ReplayOf)
}

// Matches reports whether the record satisfies a free-text or structured
// query. Field constraints (host:, status:, body:, ...) live in filter.go.
func (r *Record) Matches(query string) bool {
	q := strings.TrimSpace(query)
	if q == "" {
		return true
	}
	return ParseFilter(q).Match(r)
}

// RequestText renders the request view (status line + headers + body).
func (r *Record) RequestText() string {
	return r.compose(true, nil)
}

// ResponseText renders the response view (status line + headers + body).
func (r *Record) ResponseText() string {
	return r.compose(false, nil)
}

// ResponseTextWithBody renders the response view using a full body read back
// from the spool file instead of the capped in-memory preview. The GUI gets
// the same status line / header / encoding layout in both modes, so the JSON
// highlighter's body-start offset stays valid.
func (r *Record) ResponseTextWithBody(full []byte) string {
	return r.compose(false, full)
}

func (r *Record) compose(request bool, full []byte) string {
	var b strings.Builder
	if request {
		if r.Tunnel {
			fmt.Fprintf(&b, "%s %s %s\n", r.Method, r.Host, protocolLabel(r))
		} else {
			fmt.Fprintf(&b, "%s %s %s\n", r.Method, r.Path, protocolLabel(r))
		}
		fmt.Fprintf(&b, "Host: %s\n", r.Host)
		writeHeaders(&b, r.ReqHeaders)
		body := r.readableBody(true)
		b.WriteString("\n")
		if body == "" {
			b.WriteString("(empty body)")
		} else {
			b.WriteString(body)
			writeTruncation(&b, r.ReqTrunc)
		}
		return b.String()
	}

	if r.Err != "" {
		fmt.Fprintf(&b, "Proxy error\n\n%s\n", r.Err)
		return b.String()
	}
	if r.Status == "..." {
		return "Waiting for response..."
	}
	if r.Tunnel {
		fmt.Fprintf(&b, "HTTP/1.1 200 Connection Established\n")
		writeHeaders(&b, r.ReqHeaders)
		b.WriteString("\nHTTPS CONNECT tunnel (passthrough).\n")
		b.WriteString("This CONNECT was passed through without decryption; enable MITM to see its requests.\n")
		fmt.Fprintf(&b, "Tunneled bytes: %s\n", r.SizeLabel())
		return b.String()
	}
	fmt.Fprintf(&b, "%s %s %s\n", protocolLabel(r), r.Status, r.Reason)
	writeHeaders(&b, r.RespHeaders)
	label := r.BodyEncodingLabel(false)
	if full != nil {
		label = r.BodyEncodingLabelWith(full, false)
	}
	if label != "" {
		fmt.Fprintf(&b, "# %s（Hex 视图仍为原始字节）\n", label)
	}
	b.WriteString("\n")
	if full != nil {
		// A spooled full body replaces both the readable text and the
		// "[truncated]" marker; showing that marker on complete bytes would
		// tell the operator the inspector is still capped.
		text, enc := displayBody(full, r.RespHeaders)
		if strings.HasPrefix(enc, "unsupported:") {
			text = sanitizeBody(full)
		}
		if text == "" {
			b.WriteString("(empty body)")
		} else {
			b.WriteString(text)
		}
		return b.String()
	}
	body := r.readableBody(false)
	if body == "" {
		b.WriteString("(empty body)")
	} else {
		b.WriteString(body)
		writeTruncation(&b, r.RespTrunc)
	}
	return b.String()
}

// readableBody prefers the decoded / pretty-printed preview but falls back to
// the stored text for records that never carried raw bytes (proxy errors,
// hand-built test fixtures, older imports).
func (r *Record) readableBody(request bool) string {
	raw := r.ReqRaw
	fallback := r.ReqBody
	trunc := r.ReqTrunc
	if !request {
		raw, fallback, trunc = r.RespRaw, r.RespBody, r.RespTrunc
	}
	if len(raw) == 0 {
		if trunc {
			return fallback
		}
		return fallback
	}
	text, enc := r.DisplayBody(request)
	if strings.HasPrefix(enc, "unsupported:") {
		return fallback
	}
	return text
}

func protocolLabel(r *Record) string {
	if r.Tunnel {
		return "HTTPS/CONNECT"
	}
	if r.Scheme != "" {
		return strings.ToUpper(r.Scheme) + "/1.1"
	}
	return "HTTP/1.1"
}

func writeHeaders(b *strings.Builder, hs []Header) {
	if len(hs) == 0 {
		b.WriteString("(no headers)\n")
		return
	}
	for _, h := range hs {
		fmt.Fprintf(b, "%s: %s\n", h.Key, h.Value)
	}
}

func writeTruncation(b *strings.Builder, truncated bool) {
	if truncated {
		fmt.Fprintf(b, "\n\n... [truncated at %d bytes]", MaxBodyBytes)
	}
}

// flattenHeaders keeps HTTP headers in a stable, readable order.
func flattenHeaders(h http.Header) []Header {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Header, 0, len(keys))
	for _, k := range keys {
		for _, v := range h[k] {
			out = append(out, Header{Key: k, Value: v})
		}
	}
	return out
}

// sanitizeBody turns arbitrary bytes into something a text view can show
// without losing CJK content or dumping control characters into the UI.
func sanitizeBody(raw []byte) string {
	s := strings.ToValidUTF8(string(raw), "")
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteRune(r)
		case r < 0x20 || r == 0x7f:
			b.WriteByte('.')
		case !utf8.ValidRune(r):
			b.WriteByte('.')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}
