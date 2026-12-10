package capture

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// --- cURL -----------------------------------------------------------------

// AbsoluteURL returns a replayable URL even when the captured request line
// only carried an origin-form path (which is what reverse-proxy style clients
// send). CONNECT sessions have no path at all.
func (r *Record) AbsoluteURL() string {
	if strings.HasPrefix(r.URL, "http://") || strings.HasPrefix(r.URL, "https://") {
		return r.URL
	}
	scheme := r.Scheme
	if scheme == "" {
		scheme = "http"
	}
	if r.Tunnel {
		return scheme + "://" + r.Host
	}
	path := r.Path
	if path == "" {
		path = "/"
	}
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return scheme + "://" + r.Host + path
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// CurlCommand renders one session as a copy-pasteable shell command. Binary
// bodies are noted rather than mangled by shell quoting; the hex inspector is
// the right tool for those.
func (r *Record) CurlCommand() string {
	var b strings.Builder
	b.WriteString("curl")
	if r.Method != "" && !strings.EqualFold(r.Method, "GET") {
		b.WriteString(" -X " + shellQuote(strings.ToUpper(r.Method)))
	}
	b.WriteString(" " + shellQuote(r.AbsoluteURL()))
	for _, h := range r.ReqHeaders {
		key := strings.TrimSpace(h.Key)
		low := strings.ToLower(key)
		if key == "" || low == "content-length" || low == "host" || isHopHeader(low) ||
			strings.HasPrefix(key, ":") {
			continue
		}
		b.WriteString(" -H " + shellQuote(key+": "+h.Value))
	}
	raw := r.ReqRaw
	if len(raw) == 0 {
		raw = []byte(r.ReqBody)
	}
	if len(raw) > 0 {
		if utf8.Valid(raw) && isPrintable(raw) {
			b.WriteString(" --data-raw " + shellQuote(string(raw)))
		} else {
			fmt.Fprintf(&b, "\n  # 二进制请求体 %d 字节未内联，请在 Hex 视图中查看", len(raw))
		}
	}
	return b.String()
}

func isPrintable(b []byte) bool {
	for _, c := range b {
		if (c < 0x20 && c != '\n' && c != '\r' && c != '\t') || c == 0x7f {
			return false
		}
	}
	return true
}

// ExportCurl writes a shell script with one command per selected session. An
// empty ids slice exports everything.
func (s *Store) ExportCurl(path string, ids []int) (int, error) {
	records := s.Snapshot()
	want := make(map[int]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}
	var b strings.Builder
	b.WriteString("#!/bin/sh\n# Proxyware 会话导出\n")
	n := 0
	for i := range records {
		r := &records[i]
		if r.Tunnel || r.Status == "..." || (len(want) > 0 && !want[r.ID]) {
			continue
		}
		fmt.Fprintf(&b, "\n# #%d %s %s\n", r.ID, r.Method, r.Host)
		b.WriteString(r.CurlCommand())
		b.WriteString("\n")
		n++
	}
	if err := atomicWriteFile(path, []byte(b.String()), 0644); err != nil {
		return 0, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return n, nil
}

// --- HAR 1.2 --------------------------------------------------------------

type harHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPair struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type harPostData struct {
	MimeType string    `json:"mimeType"`
	Text     string    `json:"text,omitempty"`
	Params   []harPair `json:"params,omitempty"`
	Encoding string    `json:"encoding,omitempty"`
}

type harContent struct {
	Size     int    `json:"size"`
	MimeType string `json:"mimeType"`
	Text     string `json:"text,omitempty"`
	Encoding string `json:"encoding,omitempty"`
}

type harMessage struct {
	Method      string       `json:"method,omitempty"`
	URL         string       `json:"url,omitempty"`
	Status      int          `json:"status,omitempty"`
	StatusText  string       `json:"statusText,omitempty"`
	HTTPVersion string       `json:"httpVersion"`
	Headers     []harHeader  `json:"headers"`
	QueryString []harPair    `json:"queryString"`
	Content     harContent   `json:"content"`
	BodySize    int          `json:"bodySize"`
	PostData    *harPostData `json:"postData,omitempty"`
	RedirectURL string       `json:"redirectURL,omitempty"`
}

type harTimings struct {
	// HAR 1.2 defines dns/connect/ssl as -1 when they do not apply; tools in
	// the wild also accept 0, which is what our older exports used for the
	// unmeasured phases. We only emit them when httptrace measured a phase.
	DNS     float64 `json:"dns,omitempty"`
	Connect float64 `json:"connect,omitempty"`
	SSL     float64 `json:"ssl,omitempty"`
	Send    float64 `json:"send"`
	Wait    float64 `json:"wait"`
	Receive float64 `json:"receive"`
}

// harTimingFor maps a real phase breakdown onto the HAR timings object. For
// sessions captured before httptrace (or imported from another tool's HAR
// without timings) the whole duration stays in wait, as before.
func harTimingFor(r *Record, defaultMS float64) harTimings {
	if r.Timing == nil {
		return harTimings{Wait: defaultMS}
	}
	t := r.Timing
	return harTimings{
		DNS: t.DNS, Connect: t.Connect, SSL: t.TLS,
		Send: t.Send, Wait: t.Wait, Receive: t.Receive,
	}
}

type harEntry struct {
	StartedDateTime string     `json:"startedDateTime"`
	Time            float64    `json:"time"`
	Request         harMessage `json:"request"`
	Response        harMessage `json:"response"`
	Timings         harTimings `json:"timings"`
	Cache           struct{}   `json:"cache"`
	// HAR 1.2 allows vendor fields prefixed with "_"; this one preserves
	// the pin across Proxyware's own HAR export/import round-trip.
	Pinned bool `json:"_pinned,omitempty"`
}

type harLog struct {
	Log struct {
		Version string `json:"version"`
		Creator struct {
			Name    string `json:"name"`
			Version string `json:"version"`
		} `json:"creator"`
		Entries []harEntry `json:"entries"`
	} `json:"log"`
}

func harHeaders(hs []Header) []harHeader {
	out := make([]harHeader, 0, len(hs))
	for _, h := range hs {
		out = append(out, harHeader{Name: h.Key, Value: h.Value})
	}
	return out
}

func harQuery(rawURL string) []harPair {
	u, err := url.Parse(rawURL)
	if err != nil {
		return []harPair{}
	}
	out := make([]harPair, 0)
	for k, vs := range u.Query() {
		for _, v := range vs {
			out = append(out, harPair{Name: k, Value: v})
		}
	}
	return out
}

func harBody(raw []byte, text string, headers []Header) (harContent, string) {
	mime := BodyContentType(headers)
	if mime == "" {
		mime = "application/octet-stream"
	}
	c := harContent{Size: len(raw), MimeType: mime}
	if len(raw) == 0 {
		return c, ""
	}
	if utf8.Valid(raw) && isPrintable(raw) {
		c.Text = text
		return c, text
	}
	c.Text = base64.StdEncoding.EncodeToString(raw)
	c.Encoding = "base64"
	return c, ""
}

// ExportHAR writes a HAR 1.2 file. Undecrypted CONNECT tunnels are included
// with an empty response so downstream tools can still see the session.
func (s *Store) ExportHAR(path string) (int, error) {
	records := s.Snapshot()
	log := harLog{}
	log.Log.Version = "1.2"
	log.Log.Creator.Name = "Proxyware"
	log.Log.Creator.Version = "1.0"
	log.Log.Entries = make([]harEntry, 0, len(records))
	for i := range records {
		r := &records[i]
		// HAR content.text must describe the bytes on the wire: otherwise
		// size and text disagree and ImportHAR cannot reconstruct the body.
		// The inspector's decoded / pretty-printed view comes from
		// DisplayBody and is deliberately not persisted here.
		reqText := sanitizeBody(r.ReqRaw)
		respText := sanitizeBody(r.RespRaw)
		reqContent, reqPlain := harBody(r.ReqRaw, reqText, r.ReqHeaders)
		respContent, _ := harBody(r.RespRaw, respText, r.RespHeaders)
		status, _ := strconv.Atoi(r.Status)
		started := r.StartedAt
		if started.IsZero() {
			started = time.Now()
		}
		ms := float64(r.Duration.Microseconds()) / 1000
		e := harEntry{
			StartedDateTime: started.UTC().Format(time.RFC3339Nano),
			Time:            ms,
			Request: harMessage{
				Method:      r.Method,
				URL:         r.AbsoluteURL(),
				HTTPVersion: "HTTP/1.1",
				Headers:     harHeaders(r.ReqHeaders),
				QueryString: harQuery(r.AbsoluteURL()),
				Content:     reqContent,
				BodySize:    len(r.ReqRaw),
			},
			Response: harMessage{
				Status:      status,
				StatusText:  r.Reason,
				HTTPVersion: "HTTP/1.1",
				Headers:     harHeaders(r.RespHeaders),
				QueryString: []harPair{},
				Content:     respContent,
				BodySize:    len(r.RespRaw),
				RedirectURL: headerValue(r.RespHeaders, "Location"),
			},
			Timings: harTimingFor(r, ms),
			Pinned:  r.Pinned,
		}
		if reqPlain != "" {
			e.Request.PostData = &harPostData{
				MimeType: reqContent.MimeType,
				Text:     reqPlain,
			}
		}
		log.Log.Entries = append(log.Log.Entries, e)
	}
	data, err := json.MarshalIndent(log, "", "  ")
	if err != nil {
		return 0, fmt.Errorf("序列化 HAR 失败: %w", err)
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return 0, fmt.Errorf("写入 %s 失败: %w", path, err)
	}
	return len(log.Log.Entries), nil
}

func headerValue(hs []Header, key string) string {
	for _, h := range hs {
		if strings.EqualFold(h.Key, key) {
			return h.Value
		}
	}
	return ""
}

// --- traffic statistics ---------------------------------------------------

// Stats is the aggregate view used by the traffic panel.
type Stats struct {
	Total       int
	Errors      int
	Tunnels     int
	Replays     int
	BytesIn     int64
	BytesOut    int64
	AvgDuration time.Duration
	ByStatus    map[string]int
	ByHost      map[string]int
}

func (s *Store) Stats() Stats {
	records := s.Snapshot()
	st := Stats{
		Total:    len(records),
		ByStatus: make(map[string]int),
		ByHost:   make(map[string]int),
	}
	var total time.Duration
	counted := 0
	for i := range records {
		r := &records[i]
		st.BytesIn += int64(r.RespSize)
		st.BytesOut += int64(r.ReqSize)
		if r.Err != "" || r.Status == "ERR" {
			st.Errors++
		}
		if r.Tunnel {
			st.Tunnels++
		}
		if r.Source == "replay" {
			st.Replays++
		}
		if len(r.Status) > 0 {
			class := r.Status[:1] + "xx"
			if r.Tunnel {
				class = "TUNNEL"
			}
			st.ByStatus[class]++
		}
		if r.Host != "" {
			st.ByHost[r.Host]++
		}
		if r.Status != "..." && r.Duration > 0 {
			total += r.Duration
			counted++
		}
	}
	if counted > 0 {
		st.AvgDuration = total / time.Duration(counted)
	}
	return st
}
