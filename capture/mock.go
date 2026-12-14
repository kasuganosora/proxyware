package capture

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// MockResponse is the portable shape of a synthesised reply. Both the
// declarative MockSet and a JS script's ctx.mock() build this same value, so
// there is exactly one place that decides status codes, framing and headers.
type MockResponse struct {
	Status      int               `json:"status,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	DelayMS     int               `json:"delay_ms,omitempty"`
}

const (
	maxMockDelayMS = 2000
	maxMocks       = 64
	maxMockName    = 128
)

func (m MockResponse) Validate() error {
	if m.Status != 0 && (m.Status < 100 || m.Status > 599) {
		return fmt.Errorf("mock 响应状态码 %d 不在 100-599 范围内", m.Status)
	}
	if m.DelayMS < 0 || m.DelayMS > maxMockDelayMS {
		return fmt.Errorf("mock 延迟 %dms 超出 0-%dms 范围", m.DelayMS, maxMockDelayMS)
	}
	for k := range m.Headers {
		if k == "" || strings.ContainsAny(k, " \t\r\n:") {
			return fmt.Errorf("mock 响应头名称 %q 不合法", k)
		}
	}
	return nil
}

// mockResponse turns a validated spec into a complete HTTP response. It is
// shared by Map Local / Block rules, declarative mocks and JS ctx.mock(), and
// always sets an exact Content-Length so a chunked downstream connection can
// never hang waiting for a body the proxy already knows the length of.
func mockResponse(spec MockResponse) *http.Response {
	status := spec.Status
	if status == 0 {
		status = http.StatusOK
	}
	if spec.DelayMS > 0 {
		time.Sleep(time.Duration(spec.DelayMS) * time.Millisecond)
	}
	body := []byte(spec.Body)
	contentType := spec.ContentType
	h := make(http.Header)
	for k, v := range spec.Headers {
		h.Set(k, v)
	}
	// A rule may set Content-Type either through the dedicated field or
	// through Headers. Detection is only a fallback for neither being set;
	// otherwise a rule declaring application/json in Headers would be
	// silently downgraded to the sniffed text/plain.
	if contentType == "" {
		contentType = h.Get("Content-Type")
	}
	if contentType == "" {
		contentType = http.DetectContentType(body)
		if len(body) == 0 {
			contentType = "text/plain; charset=utf-8"
		}
	}
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.Itoa(len(body)))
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

// MockRule is a declarative, ordered mock. Enable Template to interpolate
// {{host}}, {{path}}, {{method}}, {{url}}, {{query.NAME}}, {{header.NAME}},
// {{timestamp}} and {{uuid}} in Body, ContentType and header values. A
// FilePath body is read on every hit so an edited fixture takes effect
// without reloading the rule.
type MockRule struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Enabled     bool              `json:"enabled"`
	Match       RuleMatch         `json:"match"`
	Status      int               `json:"status,omitempty"`
	Headers     map[string]string `json:"headers,omitempty"`
	ContentType string            `json:"content_type,omitempty"`
	Body        string            `json:"body,omitempty"`
	FilePath    string            `json:"file_path,omitempty"`
	DelayMS     int               `json:"delay_ms,omitempty"`
	Template    bool              `json:"template,omitempty"`
}

func (r MockRule) Validate() error {
	if len(r.Name) > maxMockName || strings.ContainsAny(r.Name, "\r\n\x00") {
		return fmt.Errorf("mock 名称过长或含有控制字符")
	}
	spec := MockResponse{Status: r.Status, Headers: r.Headers, DelayMS: r.DelayMS}
	if err := spec.Validate(); err != nil {
		return err
	}
	if strings.TrimSpace(r.Body) == "" && strings.TrimSpace(r.FilePath) == "" {
		return fmt.Errorf("mock 规则需要 body 或 file_path")
	}
	return r.Match.validate()
}

func cloneMock(r MockRule) MockRule {
	r.Match.Headers = cloneStringMap(r.Match.Headers)
	r.Headers = cloneStringMap(r.Headers)
	return r
}

// MockSet is the ordered, persisted mock list. Apply runs on proxy goroutines
// while editors replace the list, so every accessor takes the lock and
// returns detached copies. Hits is public observability for the hit rate.
type MockSet struct {
	mu     sync.RWMutex
	rules  []MockRule
	path   string
	nextID int
	hits   atomic.Uint64
}

func NewMockSet() *MockSet { return &MockSet{} }

// SetPath enables persistence. A missing file is not an error: a first run
// has no mocks yet. Malformed files are errors and leave the list intact.
func (s *MockSet) SetPath(path string) error {
	s.mu.Lock()
	s.path = path
	s.mu.Unlock()
	if path == "" {
		return nil
	}
	return s.Load(path)
}

func (s *MockSet) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

func (s *MockSet) Load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取 mock 文件失败: %w", err)
	}
	var rules []MockRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("解析 mock 文件失败: %w", err)
	}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return fmt.Errorf("第 %d 条 mock 规则无效: %w", i+1, err)
		}
	}
	return s.Replace(rules)
}

func (s *MockSet) List() []MockRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]MockRule, len(s.rules))
	for i := range s.rules {
		out[i] = cloneMock(s.rules[i])
	}
	return out
}

func (s *MockSet) Hits() uint64 { return s.hits.Load() }

func (s *MockSet) Upsert(r MockRule) (MockRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		r.Name = "mock"
	}
	if err := r.Validate(); err != nil {
		return MockRule{}, err
	}
	r = cloneMock(r)
	s.mu.Lock()
	if len(s.rules) >= maxMocks && r.ID == "" {
		s.mu.Unlock()
		return MockRule{}, fmt.Errorf("mock 数量已达上限 %d", maxMocks)
	}
	if r.ID == "" {
		// An operator-supplied explicit ID may already have used the next
		// generated number. Skip occupied IDs instead of overwriting a rule.
		for {
			s.nextID++
			r.ID = fmt.Sprintf("mock-%d", s.nextID)
			occupied := false
			for i := range s.rules {
				if s.rules[i].ID == r.ID {
					occupied = true
					break
				}
			}
			if !occupied {
				break
			}
		}
	} else if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "mock-")); err == nil && n > s.nextID {
		s.nextID = n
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
	// Persist under the write lock: saving afterwards lets a concurrent
	// Remove write a newer file that this older snapshot then overwrites.
	err := s.saveLocked()
	s.mu.Unlock()
	if err != nil {
		return MockRule{}, err
	}
	return r, nil
}

func (s *MockSet) Remove(id string) (bool, error) {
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

func (s *MockSet) SetEnabled(id string, on bool) (bool, error) {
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

func (s *MockSet) Replace(rules []MockRule) error {
	if len(rules) > maxMocks {
		return fmt.Errorf("mock 数量过多（%d > %d）", len(rules), maxMocks)
	}
	out := make([]MockRule, len(rules))
	maxID := 0
	for i := range rules {
		r := cloneMock(rules[i])
		if err := r.Validate(); err != nil {
			return fmt.Errorf("第 %d 条 mock 规则无效: %w", i+1, err)
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "mock-")); err == nil && n > maxID {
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
		// Durability is part of Replace's contract, matching RuleSet.Replace:
		// ApplyConfig must be able to roll back to a state the disk agrees with.
		s.rules, s.nextID = prev, prevNext
	}
	s.mu.Unlock()
	return err
}

func (s *MockSet) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.saveLocked()
}

// saveLocked must be called with s.mu held.
func (s *MockSet) saveLocked() error {
	path := s.path
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(s.rules, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化 mock 失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("写入 mock 文件失败: %w", err)
	}
	return nil
}

// Apply returns the first enabled mock whose match fires, and its name. The
// request body argument is the capture preview, never a second read of the
// live stream.
func (s *MockSet) Apply(req *http.Request, body []byte) (*http.Response, string) {
	return s.apply(func(m RuleMatch) bool { return m.matches(req, body) }, req)
}

// ApplyTunnel adapts mocks to an opaque CONNECT handshake: Path patterns are
// matched against the authority (the same convention as RuleSet.ApplyTunnel)
// and there is no request body to expose to templates.
func (s *MockSet) ApplyTunnel(req *http.Request) (*http.Response, string) {
	return s.apply(func(m RuleMatch) bool { return m.matchesTunnel(req) }, tunnelScriptRequest(req))
}

// tunnelScriptRequest normalises an opaque CONNECT handshake for the ctx
// object and mock templates. Go's server normally supplies a URL, but a
// hand-built request (tests, TUN, control plane) may not; a nil URL or
// Header would panic in mockVars or ctx.setHeader.
func tunnelScriptRequest(req *http.Request) *http.Request {
	if req.URL != nil && req.Header != nil {
		return req
	}
	clone := req.Clone(req.Context())
	if clone.URL == nil {
		clone.URL = &url.URL{Host: req.Host}
	}
	if clone.Header == nil {
		clone.Header = make(http.Header)
	}
	return clone
}

func (s *MockSet) apply(match func(RuleMatch) bool, req *http.Request) (*http.Response, string) {
	if s == nil {
		return nil, ""
	}
	for _, r := range s.List() {
		if !r.Enabled || !match(r.Match) {
			continue
		}
		s.hits.Add(1)
		return mockResponse(r.spec(req)), r.Name
	}
	return nil, ""
}

func (r MockRule) spec(req *http.Request) MockResponse {
	vars := mockVars(req)
	expand := func(v string) string {
		if !r.Template {
			return v
		}
		return expandMockVars(v, vars)
	}
	body := expand(r.Body)
	if r.FilePath != "" {
		if data, err := os.ReadFile(expand(r.FilePath)); err == nil {
			body = expand(string(data))
		} else {
			return MockResponse{
				Status: http.StatusBadGateway, Body: fmt.Sprintf("mock 文件读取失败: %v", err),
				Headers: expandedMockHeaders(r, expand), ContentType: expand(r.ContentType),
				DelayMS: r.DelayMS,
			}
		}
	}
	return MockResponse{
		Status: r.Status, Headers: expandedMockHeaders(r, expand),
		ContentType: expand(r.ContentType), Body: body, DelayMS: r.DelayMS,
	}
}

func expandedMockHeaders(r MockRule, expand func(string) string) map[string]string {
	headers := make(map[string]string, len(r.Headers))
	for k, v := range r.Headers {
		headers[k] = expand(v)
	}
	return headers
}

var mockVarPattern = regexp.MustCompile(`\{\{([a-zA-Z0-9_.-]+)\}\}`)

func mockVars(req *http.Request) map[string]string {
	vars := map[string]string{
		"timestamp": strconv.FormatInt(time.Now().Unix(), 10),
		"uuid":      mockUUID(),
		"method":    req.Method,
		"host":      req.Host,
		"url":       req.URL.String(),
		"path":      req.URL.RequestURI(),
	}
	for k, vs := range req.URL.Query() {
		if len(vs) > 0 {
			vars["query."+strings.ToLower(k)] = vs[0]
		}
	}
	for k, vs := range req.Header {
		if len(vs) > 0 {
			vars["header."+strings.ToLower(k)] = vs[0]
		}
	}
	return vars
}

// expandMockVars substitutes exactly once, so a captured value containing
// {{...}} can never be expanded again (or loop).
func expandMockVars(in string, vars map[string]string) string {
	return mockVarPattern.ReplaceAllStringFunc(in, func(token string) string {
		key := strings.ToLower(token[2 : len(token)-2])
		if v, ok := vars[key]; ok {
			return v
		}
		return token
	})
}

func mockUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return hex.EncodeToString(b[:])
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// MockFromRecord turns a captured exchange into a reusable mock template.
// This is the "从抓包生成 mock" half of the mock system: the match is scoped
// to the same host/path/method, and the response keeps its real status,
// content type and body so the fixture reproduces what the client saw.
func MockFromRecord(rec *Record, name string) MockRule {
	if rec == nil {
		return MockRule{}
	}
	if strings.TrimSpace(name) == "" {
		name = fmt.Sprintf("会话 #%d", rec.ID)
	}
	contentType := headerValue(rec.RespHeaders, "Content-Type")
	raw := rec.RespRaw
	if len(raw) == 0 {
		raw = []byte(rec.RespBody)
	}
	body := ""
	filePath := ""
	switch {
	case utf8Printable(raw):
		body = string(raw)
	case rec.BodyPath != "":
		// A spooled full body is the faithful fixture for binary or
		// truncated replies; FilePath is re-read on every hit.
		filePath = rec.BodyPath
	default:
		body = "二进制响应体未内联，请在 Hex 视图中查看"
	}
	status, err := strconv.Atoi(rec.Status)
	if err != nil || status < 100 || status > 599 {
		status = http.StatusOK
	}
	return MockRule{
		Name: name, Enabled: true, Status: status,
		ContentType: contentType, Body: body, FilePath: filePath,
		Match: RuleMatch{
			Host: rec.Host, Path: splitMockPath(rec.Path), Method: rec.Method,
		},
	}
}

// splitMockPath drops the query from a recorded request URI: RuleMatch.Path
// is a path condition, so keeping "?page=2" would never match a real path.
func splitMockPath(path string) string {
	if i := strings.IndexByte(path, '?'); i >= 0 {
		return path[:i]
	}
	return path
}
