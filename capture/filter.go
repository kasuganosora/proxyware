package capture

import (
	"strconv"
	"strings"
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
}

// IsStructured reports whether the query used at least one field constraint.
func (f Filter) IsStructured() bool {
	return f.Host != "" || f.Method != "" || f.Status != "" || f.Body != "" ||
		f.Scheme != "" || f.Source != "" || f.ID > 0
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
		case "id":
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				f.ID = n
			} else {
				free = append(free, tok)
			}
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

// Match applies every constraint to a record.
func (f Filter) Match(r *Record) bool {
	if r == nil {
		return false
	}
	if f.ID > 0 && r.ID != f.ID {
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
