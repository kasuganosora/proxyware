package capture

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
)

// RuleKind is the action a rule performs once its match succeeds.
type RuleKind string

const (
	RuleBlock     RuleKind = "block"
	RuleRewrite   RuleKind = "rewrite"
	RuleMapLocal  RuleKind = "map-local"
	RuleMapRemote RuleKind = "map-remote"
)

// RuleMatch selects exchanges. Every non-empty field must match (AND).
// Host/Path are case-insensitive substrings; a trailing "*" on Path means
// "starts with". Method is compared case-insensitively. Headers requires the
// named header to be present, optionally containing a value; Body matches the
// capture preview of the request body. Regex switches Host/Path/Header/Body
// comparisons to case-insensitive regular expressions. Negate inverts the
// whole conjunction, which is how "everything except ..." rules are written.
type RuleMatch struct {
	Host    string            `json:"host,omitempty"`
	Path    string            `json:"path,omitempty"`
	Method  string            `json:"method,omitempty"`
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Regex   bool              `json:"regex,omitempty"`
	Negate  bool              `json:"negate,omitempty"`
}

// Rule is one declarative traffic modification. Rules are applied in list
// order, and every firing rule is recorded on the session as a rule hit.
type Rule struct {
	ID      string    `json:"id"`
	Name    string    `json:"name"`
	Enabled bool      `json:"enabled"`
	Kind    RuleKind  `json:"kind"`
	Match   RuleMatch `json:"match"`
	// Rewrite (request)
	SetHeaders  map[string]string `json:"set_headers,omitempty"`
	DelHeaders  []string          `json:"del_headers,omitempty"`
	PathRewrite string            `json:"path_rewrite,omitempty"`
	// Rewrite (response). A rewrite rule may act on either or both halves;
	// only rules carrying these fields fire in the response phase.
	SetRespHeaders map[string]string `json:"set_resp_headers,omitempty"`
	DelRespHeaders []string          `json:"del_resp_headers,omitempty"`
	StatusRewrite  int               `json:"status_rewrite,omitempty"`
	BodyRewrite    string            `json:"body_rewrite,omitempty"`
	// Map Remote
	TargetHost   string `json:"target_host,omitempty"`
	TargetScheme string `json:"target_scheme,omitempty"`
	// Map Local
	FilePath    string `json:"file_path,omitempty"`
	ContentType string `json:"content_type,omitempty"`
	// Block / local response
	Status int    `json:"status,omitempty"`
	Body   string `json:"body,omitempty"`
}

// Validate rejects rules that would silently do nothing or produce an
// invalid HTTP response. It runs before the rule is stored.
func (r Rule) Validate() error {
	switch r.Kind {
	case RuleBlock, RuleRewrite, RuleMapLocal, RuleMapRemote:
	default:
		return fmt.Errorf("未知规则类型 %q", r.Kind)
	}
	if r.Kind == RuleBlock || r.Kind == RuleMapLocal {
		if r.Status != 0 && (r.Status < 100 || r.Status > 599) {
			return fmt.Errorf("响应状态码 %d 不在 100-599 范围内", r.Status)
		}
	}
	if r.Kind == RuleMapRemote {
		if strings.TrimSpace(r.TargetHost) == "" {
			return fmt.Errorf("Map Remote 规则需要 target_host")
		}
		if strings.ContainsAny(r.TargetHost, " /\\?#@") {
			return fmt.Errorf("target_host %q 不是合法的 authority", r.TargetHost)
		}
	}
	if r.Kind == RuleMapLocal && strings.TrimSpace(r.FilePath) == "" && strings.TrimSpace(r.Body) == "" {
		return fmt.Errorf("Map Local 规则需要 file_path 或内联 body")
	}
	for k := range r.SetHeaders {
		if strings.ContainsAny(k, " \t\r\n:") || k == "" {
			return fmt.Errorf("请求头名称 %q 不合法", k)
		}
	}
	for _, k := range r.DelHeaders {
		if strings.ContainsAny(k, " \t\r\n:") || k == "" {
			return fmt.Errorf("请求头名称 %q 不合法", k)
		}
	}
	if err := r.Match.validate(); err != nil {
		return err
	}
	if r.StatusRewrite != 0 && (r.StatusRewrite < 100 || r.StatusRewrite > 599) {
		return fmt.Errorf("重写响应状态码 %d 不在 100-599 范围内", r.StatusRewrite)
	}
	for k := range r.SetRespHeaders {
		if strings.ContainsAny(k, " \t\r\n:") || k == "" {
			return fmt.Errorf("响应头名称 %q 不合法", k)
		}
	}
	for _, k := range r.DelRespHeaders {
		if strings.ContainsAny(k, " \t\r\n:") || k == "" {
			return fmt.Errorf("响应头名称 %q 不合法", k)
		}
	}
	return nil
}

// ruleMatchInput is the transport-independent shape of a match. CONNECT has
// no path and no body, response-side rules reuse the outbound request, and
// the request-phase pipeline also has the body capture preview available.
type ruleMatchInput struct {
	host, path, method string
	header             http.Header
	body               []byte
}

func (m RuleMatch) empty() bool {
	return m.Host == "" && m.Path == "" && m.Method == "" &&
		len(m.Headers) == 0 && m.Body == ""
}

// matchRegex compiles patterns on demand and caches them. Rules are edited
// far less often than they are matched, but a hot proxy applies them to every
// exchange, so recompiling per request is not acceptable.
var matchRegexCache sync.Map // string -> *matchRegexCacheEntry

type matchRegexCacheEntry struct {
	re  *regexp.Regexp
	err error
}

func matchRegex(pattern string) (*regexp.Regexp, error) {
	if v, ok := matchRegexCache.Load(pattern); ok {
		e := v.(*matchRegexCacheEntry)
		return e.re, e.err
	}
	re, err := regexp.Compile("(?i)" + pattern)
	e := &matchRegexCacheEntry{re: re, err: err}
	actual, _ := matchRegexCache.LoadOrStore(pattern, e)
	entry := actual.(*matchRegexCacheEntry)
	return entry.re, entry.err
}

// matchText compares a condition to a value; pathPrefix preserves the
// long-standing trailing-* spelling when Regex is off.
func (m RuleMatch) matchText(want, got string, pathPrefix bool) bool {
	if m.Regex {
		re, err := matchRegex(want)
		return err == nil && re.MatchString(got)
	}
	w, g := strings.ToLower(want), strings.ToLower(got)
	if pathPrefix {
		return strings.HasPrefix(g, strings.TrimSuffix(w, "*"))
	}
	return strings.Contains(g, w)
}

func (m RuleMatch) matchesInput(in ruleMatchInput) bool {
	// An empty match is "all exchanges"; Negate must not turn that into
	// "no exchanges" when a rule is still being drafted in the editor.
	if m.empty() {
		return true
	}
	ok := true
	if m.Host != "" {
		ok = m.matchText(m.Host, in.host, false)
	}
	if ok && m.Path != "" {
		ok = m.matchText(m.Path, in.path, !m.Regex && strings.HasSuffix(m.Path, "*"))
	}
	if ok && m.Method != "" {
		ok = strings.EqualFold(m.Method, in.method)
	}
	if ok && len(m.Headers) > 0 {
		for k, v := range m.Headers {
			vals := in.header.Values(http.CanonicalHeaderKey(k))
			if len(vals) == 0 {
				ok = false
				break
			}
			if v == "" {
				continue
			}
			if !m.matchText(v, strings.Join(vals, "\n"), false) {
				ok = false
				break
			}
		}
	}
	if ok && m.Body != "" {
		ok = m.matchText(m.Body, string(in.body), false)
	}
	if m.Negate {
		return !ok
	}
	return ok
}

func (m RuleMatch) matches(req *http.Request, body []byte) bool {
	return m.matchesInput(ruleMatchInput{
		host: req.Host, path: req.URL.RequestURI(), method: req.Method,
		header: req.Header, body: body,
	})
}

// matchesTunnel adapts RuleMatch to an opaque CONNECT request. Go's HTTP
// server parses "CONNECT example.com:443 HTTP/1.1" into a URL with only Host
// set: RequestURI() is "/" and there is no path at all. Matching Path against
// that value would make every path rule a no-op on tunnels, so Path patterns
// are matched against the authority instead. CONNECT also carries no body,
// so a body condition never matches here.
func (m RuleMatch) matchesTunnel(req *http.Request) bool {
	return m.matchesInput(ruleMatchInput{
		host: req.Host, path: req.Host, method: req.Method, header: req.Header,
	})
}

// RuleSet is the ordered, persisted rule list. Apply runs on proxy goroutines
// while the GUI edits the list, so every accessor takes the lock and returns
// detached copies.
type RuleSet struct {
	mu     sync.RWMutex
	rules  []Rule
	path   string
	nextID int
}

func NewRuleSet() *RuleSet { return &RuleSet{} }

// SetPath enables persistence at path. Load is attempted immediately; a
// missing file is not an error because a first run has no rules yet.
func (s *RuleSet) SetPath(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	return s.Load(path)
}

func (s *RuleSet) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// Load replaces the in-memory rules. A malformed file is an error and leaves
// the current list intact — the same guarantee ImportJSON provides.
func (s *RuleSet) Load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取规则文件失败: %w", err)
	}
	var rules []Rule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("解析规则文件失败: %w", err)
	}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return fmt.Errorf("第 %d 条规则无效: %w", i+1, err)
		}
	}
	s.mu.Lock()
	s.rules = rules
	maxID := 0
	for _, r := range rules {
		if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "rule-")); err == nil && n > maxID {
			maxID = n
		}
	}
	if maxID > s.nextID {
		s.nextID = maxID
	}
	s.mu.Unlock()
	return nil
}

func (s *RuleSet) Save() error {
	s.mu.RLock()
	path := s.path
	out := make([]Rule, len(s.rules))
	for i := range s.rules {
		r := s.rules[i]
		out[i] = cloneRule(r)
	}
	s.mu.RUnlock()
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化规则失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("写入规则文件失败: %w", err)
	}
	return nil
}

// cloneRule detaches every reference-typed field. RuleSet is read by proxy
// goroutines while the GUI edits rules, so a shared map would be a data race
// and a silent cross-rule mutation.
// maxMatchRegexLen keeps a hand-edited rule file from installing a huge or
// pathological pattern that every exchange would then pay to evaluate.
const maxMatchRegexLen = 256

func (m RuleMatch) validate() error {
	for k := range m.Headers {
		if strings.ContainsAny(k, " \t\r\n:") || k == "" {
			return fmt.Errorf("匹配请求头名称 %q 不合法", k)
		}
	}
	if !m.Regex {
		return nil
	}
	patterns := []string{m.Host, m.Path, m.Body}
	for _, v := range m.Headers {
		if v != "" {
			patterns = append(patterns, v)
		}
	}
	for _, p := range patterns {
		if p == "" {
			continue
		}
		if len(p) > maxMatchRegexLen {
			return fmt.Errorf("匹配正则过长（%d > %d）", len(p), maxMatchRegexLen)
		}
		if _, err := matchRegex(p); err != nil {
			return fmt.Errorf("匹配正则 %q 无效: %w", p, err)
		}
	}
	return nil
}

func cloneRule(r Rule) Rule {
	r.Match.Headers = cloneStringMap(r.Match.Headers)
	r.SetHeaders = cloneStringMap(r.SetHeaders)
	r.SetRespHeaders = cloneStringMap(r.SetRespHeaders)
	r.DelHeaders = append([]string(nil), r.DelHeaders...)
	r.DelRespHeaders = append([]string(nil), r.DelRespHeaders...)
	return r
}

func (s *RuleSet) List() []Rule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Rule, len(s.rules))
	for i := range s.rules {
		r := s.rules[i]
		out[i] = cloneRule(r)
	}
	return out
}

// Upsert inserts or replaces a rule by ID. An empty ID allocates one.
func (s *RuleSet) Upsert(r Rule) (Rule, error) {
	if strings.TrimSpace(r.Name) == "" {
		r.Name = string(r.Kind)
	}
	if err := r.Validate(); err != nil {
		return Rule{}, err
	}
	r = cloneRule(r)
	s.mu.Lock()
	if r.ID == "" {
		s.nextID++
		r.ID = fmt.Sprintf("rule-%d", s.nextID)
	}
	found := false
	for i := range s.rules {
		if s.rules[i].ID == r.ID {
			s.rules[i] = r
			found = true
			break
		}
	}
	if !found {
		s.rules = append(s.rules, r)
	}
	// Persist while still holding the write lock. Saving afterwards lets a
	// concurrent Remove/SetEnabled/Upsert write a newer file that this older
	// snapshot then overwrites: memory stays correct, but a restart resurrects
	// rules the GUI had already deleted.
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return Rule{}, err
	}
	return r, nil
}

func (s *RuleSet) Remove(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules = append(s.rules[:i], s.rules[i+1:]...)
			return true, s.saveLocked()
		}
	}
	return false, nil
}

func (s *RuleSet) SetEnabled(id string, on bool) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.rules {
		if s.rules[i].ID == id {
			s.rules[i].Enabled = on
			return true, s.saveLocked()
		}
	}
	return false, nil
}

// saveLocked must be called with s.mu held. Save() takes RLock, so it cannot
// be reused from inside a write lock.
func (s *RuleSet) saveLocked() error {
	path := s.path
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.rules, "", "  ")
	if err != nil {
		return err
	}
	// BreakpointManager.saveLocked already does this. Without it, a -rules
	// path (or a preset imported into one) inside a not-yet-created config
	// directory makes every Upsert/Replace fail with "no such file or
	// directory" after the in-memory rule was already installed.
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return atomicWriteFile(path, append(data, '\n'), 0644)
}

// Apply runs every enabled rule against an outbound request. It returns a
// synthesised response when a short-circuiting rule fires, plus the names of
// all rules that matched. req is mutated in place (it is already a clone).
func (s *RuleSet) Apply(req *http.Request) (*http.Response, []string) {
	return s.apply(req, nil)
}

// apply is the request-phase entry point used by the exchange pipeline, which
// already holds the captured request body. Body conditions match that preview
// (MaxBodyBytes), never a second unbounded read of the live request stream.
func (s *RuleSet) apply(req *http.Request, body []byte) (*http.Response, []string) {
	if s == nil {
		return nil, nil
	}
	var hits []string
	for _, r := range s.List() {
		if !r.Enabled || !r.Match.matches(req, body) {
			continue
		}
		// A rewrite rule with only response-side fields belongs to
		// ApplyResponse; counting it here would duplicate its rule hit.
		if r.Kind == RuleRewrite && !r.hasRequestRewrite() {
			continue
		}
		hits = append(hits, r.Name)
		switch r.Kind {
		case RuleRewrite:
			for k, v := range r.SetHeaders {
				req.Header.Set(k, v)
			}
			for _, k := range r.DelHeaders {
				req.Header.Del(k)
			}
			if r.PathRewrite != "" {
				path := r.PathRewrite
				if !strings.HasPrefix(path, "/") {
					path = "/" + path
				}
				u := *req.URL
				u.Path = path
				u.RawPath = ""
				u.RawQuery = ""
				if i := strings.IndexByte(path, '?'); i >= 0 {
					u.Path = path[:i]
					u.RawQuery = path[i+1:]
				}
				req.URL = &u
			}
		case RuleMapRemote:
			scheme := r.TargetScheme
			if scheme == "" {
				scheme = req.URL.Scheme
			}
			req.URL.Scheme = scheme
			req.URL.Host = r.TargetHost
			req.Host = r.TargetHost
		case RuleMapLocal, RuleBlock:
			return syntheticResponse(r), hits
		}
	}
	return nil, hits
}

// TunnelRuleDecision is the outcome of applying rules to an opaque CONNECT
// tunnel. Only actions with a real tunnel meaning take effect: Block / Map
// Local short-circuit the handshake, Map Remote changes the dial target.
// Rewrite rules have no headers, path or body to act on here, so they are
// reported as Ignored rather than recorded as a hit that did nothing.
type TunnelRuleDecision struct {
	Resp    *http.Response
	Target  string
	Hits    []string
	Ignored []string
}

// ApplyTunnel runs enabled rules in list order against a CONNECT request.
// Unlike Apply it never mutates req: the CONNECT handshake headers are not
// forwarded to the origin, so rewriting them would be a silent no-op.
func (s *RuleSet) ApplyTunnel(req *http.Request) TunnelRuleDecision {
	var d TunnelRuleDecision
	if s == nil {
		return d
	}
	for _, r := range s.List() {
		if !r.Enabled || !r.Match.matchesTunnel(req) {
			continue
		}
		switch r.Kind {
		case RuleBlock, RuleMapLocal:
			d.Hits = append(d.Hits, r.Name)
			d.Resp = syntheticResponse(r)
			return d
		case RuleMapRemote:
			d.Hits = append(d.Hits, r.Name)
			d.Target = r.TargetHost
		case RuleRewrite:
			d.Ignored = append(d.Ignored, r.Name)
		}
	}
	return d
}

func syntheticResponse(r Rule) *http.Response {
	status := r.Status
	if status == 0 {
		if r.Kind == RuleBlock {
			status = http.StatusForbidden
		} else {
			status = http.StatusOK
		}
	}
	body := []byte(r.Body)
	if r.Kind == RuleMapLocal && r.FilePath != "" {
		if data, err := os.ReadFile(r.FilePath); err == nil {
			body = data
		} else {
			body = []byte(fmt.Sprintf("Map Local 读取失败: %v", err))
			status = http.StatusBadGateway
		}
	}
	contentType := r.ContentType
	if contentType == "" {
		contentType = http.DetectContentType(body)
		if len(body) == 0 {
			contentType = "text/plain; charset=utf-8"
		}
	}
	h := make(http.Header)
	h.Set("Content-Type", contentType)
	h.Set("X-Proxyware-Rule", r.Name)
	return &http.Response{
		StatusCode:    status,
		Status:        fmt.Sprintf("%d %s", status, http.StatusText(status)),
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        h,
		Body:          io.NopCloser(strings.NewReader(string(body))),
		ContentLength: int64(len(body)),
	}
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

// Replace installs a whole validated rule list, rebuilding nextID from the
// supplied IDs so a later Upsert cannot overwrite an imported rule. It is the
// bulk counterpart of Upsert/Remove and is used by configuration presets.
func (s *RuleSet) Replace(rules []Rule) error {
	out := make([]Rule, len(rules))
	maxID := 0
	for i := range rules {
		r := cloneRule(rules[i])
		if err := r.Validate(); err != nil {
			return fmt.Errorf("第 %d 条规则无效: %w", i+1, err)
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "rule-")); err == nil && n > maxID {
			maxID = n
		}
		out[i] = r
	}
	s.mu.Lock()
	prev, prevNext := s.rules, s.nextID
	s.rules = out
	if maxID > s.nextID {
		s.nextID = maxID
	}
	err := s.saveLocked()
	if err != nil {
		// Durability is part of Replace's contract: returning an error while
		// leaving the new list in memory would make ApplyConfig's rollback
		// and the next restart disagree about the live rules.
		s.rules, s.nextID = prev, prevNext
	}
	s.mu.Unlock()
	return err
}
