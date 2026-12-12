package capture

import (
	"strconv"
	"strings"
	"time"
)

// Filter is a structured query. A bare query is free text; `key:value`
// tokens constrain one field. All constraints are AND'ed, so
// "status:4 host:api body:token" narrows progressively instead of matching
// anything that happens to contain one of the words.
type Filter struct {
	Text   string
	Host   string
	Method string
	Status string
	Body   string
	Scheme string
	Source string
	ID     int
	Query  string
	// Structured keys for the metadata a debugging proxy is expected to
	// filter on: MIME type, wire protocol, annotations and capture flags.
	ContentType string
	Protocol    string
	Tag         string
	Note        string
	Flag        string
	// Provenance and modification provenance: which client sent it, which
	// rule / breakpoint / network tool touched it. These values were already
	// in FilterText but could not be constrained to their own field.
	Client     string
	Rule       string
	Breakpoint string
	Tool       string
	// Header constrains "Key: Value" across both halves; Cookie narrows the
	// search to Cookie / Set-Cookie only.
	Header string
	Cookie string

	// Numeric range constraints. A zero bound means "no limit", which lets a
	// plain query and the default slider positions stay inert. Duration is in
	// nanoseconds (time.Duration) while sizes are bytes; hosts convert their
	// own units before assigning these fields.
	MinDuration time.Duration
	MaxDuration time.Duration
	MinSize     int
	MaxSize     int
}

// IsStructured reports whether the query used at least one field constraint.
func (f Filter) IsStructured() bool {
	return f.Host != "" || f.Method != "" || f.Status != "" || f.Body != "" ||
		f.Scheme != "" || f.Source != "" || f.ID > 0 || f.ContentType != "" ||
		f.Protocol != "" || f.Tag != "" || f.Note != "" || f.Flag != "" ||
		f.Client != "" || f.Rule != "" || f.Breakpoint != "" || f.Tool != "" ||
		f.Header != "" || f.Cookie != "" ||
		f.MinDuration > 0 || f.MaxDuration > 0 || f.MinSize > 0 || f.MaxSize > 0
}

// ParseFilter splits a query into field constraints and free text. Quoted
// values ("host:\"api example\"") are supported so hosts with spaces still
// work. Unknown keys stay part of the free text rather than being dropped.
func ParseFilter(query string) Filter {
	f := Filter{Query: query}
	var free []string
	for _, tok := range splitQuery(query) {
		key, value, ok := strings.Cut(tok, ":")
		if !ok || value == "" {
			free = append(free, tok)
			continue
		}
		value = strings.ToLower(value)
		switch strings.ToLower(key) {
		case "host":
			f.Host = value
		case "method":
			f.Method = value
		case "status", "code":
			f.Status = value
		case "body":
			f.Body = value
		case "scheme", "proto":
			f.Scheme = value
		case "source":
			f.Source = value
		case "type", "mime", "content-type":
			f.ContentType = value
		// "proto" is a long-standing alias for the transport scheme (http vs
		// https); "protocol" matches the wire protocol label instead. Do not
		// alias "http": the search box routinely receives pasted URLs, and
		// "http://x" must stay free text.
		case "protocol":
			f.Protocol = normaliseProtocolFilter(value)
		case "client", "from":
			f.Client = value
		case "rule", "rule-hit":
			f.Rule = value
		case "breakpoint", "bp":
			f.Breakpoint = value
		case "tool":
			f.Tool = value
		case "header", "hdr":
			f.Header = value
		case "cookie", "set-cookie":
			f.Cookie = value
		case "tag":
			f.Tag = value
		case "note":
			f.Note = value
		case "flag", "is":
			if knownFilterFlag(value) {
				f.Flag = value
			} else {
				free = append(free, tok)
			}
		case "id":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				f.ID = n
			} else {
				free = append(free, tok)
			}
		case "duration", "latency", "time":
			lo, hi, ok := splitRange(value)
			if !ok {
				free = append(free, tok)
				continue
			}
			minD, minOK := parseDurationBound(lo)
			maxD, maxOK := parseDurationBound(hi)
			if !minOK || !maxOK {
				free = append(free, tok)
				continue
			}
			f.MinDuration, f.MaxDuration = minD, maxD
		case "size", "bytes":
			lo, hi, ok := splitRange(value)
			if !ok {
				free = append(free, tok)
				continue
			}
			minS, minOK := parseSizeBound(lo)
			maxS, maxOK := parseSizeBound(hi)
			if !minOK || !maxOK {
				free = append(free, tok)
				continue
			}
			f.MinSize, f.MaxSize = minS, maxS
		default:
			free = append(free, tok)
		}
	}
	f.Text = strings.ToLower(strings.Join(free, " "))
	return f
}

// splitQuery is a tiny shell-like tokenizer: whitespace separates tokens,
// single or double quotes group them, and quotes are removed.
func splitQuery(s string) []string {
	var out []string
	var b strings.Builder
	var quote rune
	for _, r := range s {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				b.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
		case r == ' ' || r == '\t' || r == '\n':
			if b.Len() > 0 {
				out = append(out, b.String())
				b.Reset()
			}
		default:
			b.WriteRune(r)
		}
	}
	if b.Len() > 0 {
		out = append(out, b.String())
	}
	return out
}

// splitRange turns a numeric range token into optional lower/upper bounds.
// Accepted spellings: "10-500", ">10", "<500", or a bare "10" (lower bound
// only). An empty part means "unbounded", which maps to a zero Filter field.
func splitRange(v string) (string, string, bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return "", "", false
	}
	switch {
	case strings.HasPrefix(v, ">"):
		lo := strings.TrimSpace(strings.TrimPrefix(v, ">"))
		return lo, "", lo != ""
	case strings.HasPrefix(v, "<"):
		hi := strings.TrimSpace(strings.TrimPrefix(v, "<"))
		return "", hi, hi != ""
	}
	// A leading minus would be a negative bound, not a separator.
	if i := strings.Index(v[1:], "-"); i >= 0 {
		lo := strings.TrimSpace(v[:i+1])
		hi := strings.TrimSpace(v[i+2:])
		if lo == "" && hi == "" {
			return "", "", false
		}
		return lo, hi, true
	}
	return v, "", true
}

func parseDurationBound(s string) (time.Duration, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, true
	}
	unit := float64(time.Millisecond)
	switch {
	case strings.HasSuffix(s, "ms"):
		s = strings.TrimSuffix(s, "ms")
	case strings.HasSuffix(s, "s"):
		s = strings.TrimSuffix(s, "s")
		unit = float64(time.Second)
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(n * unit), true
}

func parseSizeBound(s string) (int, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, true
	}
	unit := 1.0
	switch {
	case strings.HasSuffix(s, "kb"), strings.HasSuffix(s, "k"):
		unit = 1024
		s = strings.TrimSuffix(strings.TrimSuffix(s, "kb"), "k")
	case strings.HasSuffix(s, "mb"), strings.HasSuffix(s, "m"):
		unit = 1024 * 1024
		s = strings.TrimSuffix(strings.TrimSuffix(s, "mb"), "m")
	case strings.HasSuffix(s, "b"):
		s = strings.TrimSuffix(s, "b")
	}
	n, err := strconv.ParseFloat(strings.TrimSpace(s), 64)
	if err != nil || n < 0 {
		return 0, false
	}
	return int(n * unit), true
}

// Match applies every constraint to a record.
func (f Filter) Match(r *Record) bool {
	if r == nil {
		return false
	}
	if f.ID > 0 && r.ID != f.ID {
		return false
	}
	if f.MinDuration > 0 && r.Duration < f.MinDuration {
		return false
	}
	if f.MaxDuration > 0 && r.Duration > f.MaxDuration {
		return false
	}
	if f.MinSize > 0 && r.RespSize < f.MinSize {
		return false
	}
	if f.MaxSize > 0 && r.RespSize > f.MaxSize {
		return false
	}
	if f.Text != "" && !strings.Contains(r.FilterText(), f.Text) {
		return false
	}
	if f.Host != "" && !strings.Contains(strings.ToLower(r.Host), f.Host) {
		return false
	}
	if f.Method != "" && !strings.Contains(strings.ToLower(r.Method), f.Method) {
		return false
	}
	if f.Scheme != "" && !strings.Contains(strings.ToLower(r.SchemeLabel()), f.Scheme) {
		return false
	}
	if f.Source != "" && !strings.Contains(strings.ToLower(r.Source), f.Source) {
		return false
	}
	if f.Status != "" && !statusMatches(r, f.Status) {
		return false
	}
	if f.ContentType != "" && !strings.Contains(strings.ToLower(r.ContentTypeLabel()), f.ContentType) {
		return false
	}
	if f.Protocol != "" && !strings.Contains(strings.ToLower(r.ProtocolLabel()), f.Protocol) {
		return false
	}
	if f.Note != "" && !strings.Contains(strings.ToLower(r.Note), f.Note) {
		return false
	}
	if f.Tag != "" {
		found := false
		for _, tag := range r.Tags {
			if strings.Contains(strings.ToLower(tag), f.Tag) {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	if f.Flag != "" && !filterFlagMatches(r, f.Flag) {
		return false
	}
	if f.Client != "" && !strings.Contains(strings.ToLower(r.ClientAddr), f.Client) {
		return false
	}
	if f.Rule != "" && !filterListMatches(f.Rule, r.RuleHits) {
		return false
	}
	if f.Breakpoint != "" && !strings.Contains(strings.ToLower(r.Breakpoint), f.Breakpoint) {
		return false
	}
	if f.Tool != "" && !filterListMatches(normaliseToolFilter(f.Tool), r.Tools) {
		return false
	}
	if f.Header != "" && !strings.Contains(strings.ToLower(
		headerText(r.ReqHeaders)+" "+headerText(r.RespHeaders)), f.Header) {
		return false
	}
	if f.Cookie != "" && !strings.Contains(strings.ToLower(cookieText(r)), f.Cookie) {
		return false
	}
	if f.Body != "" {
		hay := strings.ToLower(r.ReqBody + "\n" + r.RespBody)
		if !strings.Contains(hay, f.Body) {
			// Also look inside decoded bodies: a gzip response has no plain
			// text in RespBody, but the user still expects body: to find it.
			req, _ := r.DisplayBody(true)
			resp, _ := r.DisplayBody(false)
			if !strings.Contains(strings.ToLower(req+"\n"+resp), f.Body) {
				return false
			}
		}
	}
	return true
}

// normaliseProtocolFilter expands the short spellings people actually type
// into the corresponding fragment of Record.ProtocolLabel().
func normaliseProtocolFilter(v string) string {
	switch v {
	case "h1", "http1", "http/1", "http/1.1":
		return "http/1"
	case "h2", "http2", "http/2", "http/2.0":
		return "http/2"
	case "ws", "websocket":
		return "websocket"
	case "connect", "https/connect":
		return "https/connect"
	}
	return v
}

// filterListMatches applies a lowercased needle to a list of labels. The
// needle is already lowercased by ParseFilter; labels are matched case
// insensitively so Chinese tool names and ASCII rule names behave the same.
func filterListMatches(needle string, values []string) bool {
	for _, v := range values {
		if strings.Contains(strings.ToLower(v), needle) {
			return true
		}
	}
	return false
}

// normaliseToolFilter lets people type the English tool names used in the
// Charles/Proxyman UI while the recorded labels stay human-readable Chinese.
func normaliseToolFilter(v string) string {
	switch v {
	case "nocaching", "no-caching", "no_cache", "cache", "caching", "nocache":
		return strings.ToLower(ToolNoCaching)
	case "blockcookies", "block-cookies", "no-cookies", "cookie", "cookies":
		return strings.ToLower(ToolBlockCookies)
	}
	return v
}

// knownFilterFlag keeps an unknown flag in the free text instead of silently
// turning the whole query into a no-match structured filter.
func knownFilterFlag(v string) bool {
	switch v {
	case "mitm", "tunnel", "tun", "replay", "compose", "pinned", "star", "websocket", "ws", "h2", "error", "err":
		return true
	}
	return false
}

func filterFlagMatches(r *Record, flag string) bool {
	proto := strings.ToLower(r.ProtocolLabel())
	switch flag {
	case "mitm":
		return r.MITM
	case "tunnel":
		return r.Tunnel
	case "tun":
		return strings.EqualFold(r.Source, "tun")
	case "replay":
		return strings.EqualFold(r.Source, "replay") || r.ReplayOf > 0
	case "compose":
		// A request built from scratch has no source session; replay:true
		// still matches it because both travel through ReplayCustom.
		return strings.EqualFold(r.Source, "replay") && r.ReplayOf == 0
	case "pinned", "star":
		return r.Pinned
	case "websocket", "ws":
		return strings.Contains(proto, "websocket")
	case "h2":
		return strings.Contains(proto, "http/2")
	case "error", "err":
		return strings.EqualFold(r.Status, "ERR") || strings.HasPrefix(r.Status, "4") ||
			strings.HasPrefix(r.Status, "5")
	}
	return false
}

func statusMatches(r *Record, want string) bool {
	status := strings.ToLower(r.Status)
	if strings.HasPrefix(status, want) {
		return true
	}
	// status:4xx / status:4 matches the whole class.
	w := strings.TrimSuffix(strings.TrimSuffix(want, "xx"), "x")
	if len(w) == 1 && w[0] >= '1' && w[0] <= '5' {
		return strings.HasPrefix(status, w) && len(status) == 3
	}
	return strings.Contains(strings.ToLower(r.StatusLabel()), want)
}

// FilterRecords applies a query to a snapshot.
func FilterRecords(records []Record, query string) []Record {
	q := strings.TrimSpace(query)
	if q == "" {
		return records
	}
	f := ParseFilter(q)
	out := make([]Record, 0, len(records))
	for i := range records {
		if f.Match(&records[i]) {
			out = append(out, records[i])
		}
	}
	return out
}
