package capture

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// BreakPhase selects which half of an exchange a breakpoint pauses.
type BreakPhase string

const (
	BreakRequest  BreakPhase = "request"
	BreakResponse BreakPhase = "response"
	BreakBoth     BreakPhase = "both"
	// BreakFrame pauses an individual WebSocket frame after the upgrade.
	// The operator edits the frame payload in the same paused view used by
	// HTTP exchanges.
	BreakFrame BreakPhase = "frame"
)

// BreakAction is what the operator chose for a paused exchange.
type BreakAction string

const (
	BreakContinue BreakAction = "continue"
	BreakDrop     BreakAction = "drop"
)

// BreakpointRule pauses matching exchanges. Unlike a rule it does not change
// traffic by itself: it hands the exchange to an operator who can edit it.
type BreakpointRule struct {
	ID      string     `json:"id"`
	Name    string     `json:"name"`
	Enabled bool       `json:"enabled"`
	Phase   BreakPhase `json:"phase"`
	Host    string     `json:"host,omitempty"`
	Path    string     `json:"path,omitempty"`
	Method  string     `json:"method,omitempty"`
	// The same condition set RuleMatch supports: headers, body, regex and
	// negation. Keeping the flat host/path/method fields preserves every
	// breakpoint file written before these were added.
	Headers map[string]string `json:"headers,omitempty"`
	Body    string            `json:"body,omitempty"`
	Regex   bool              `json:"regex,omitempty"`
	Negate  bool              `json:"negate,omitempty"`
	// Frame-phase selectors. Direction/Opcode are ignored for HTTP phases so
	// existing breakpoint files keep their meaning.
	Direction string `json:"direction,omitempty"`
	Opcode    int    `json:"opcode,omitempty"`
}

func cloneBreakpointRule(r BreakpointRule) BreakpointRule {
	r.Headers = cloneStringMap(r.Headers)
	return r
}

func (r BreakpointRule) matchCondition() RuleMatch {
	return RuleMatch{
		Host: r.Host, Path: r.Path, Method: r.Method,
		Headers: r.Headers, Body: r.Body, Regex: r.Regex, Negate: r.Negate,
	}
}

func (r BreakpointRule) Validate() error {
	switch r.Phase {
	case BreakRequest, BreakResponse, BreakBoth, BreakFrame:
	default:
		return fmt.Errorf("未知断点阶段 %q", r.Phase)
	}
	if err := r.matchCondition().validate(); err != nil {
		return err
	}
	if r.Phase == BreakFrame {
		switch strings.ToLower(strings.TrimSpace(r.Direction)) {
		case "", "both", "client", "server":
		default:
			return fmt.Errorf("帧断点方向 %q 无效", r.Direction)
		}
		if r.Opcode < 0 || r.Opcode > 15 {
			return fmt.Errorf("帧断点 opcode %d 无效", r.Opcode)
		}
	}
	return nil
}

// matches evaluates the phase and then reuses RuleMatch so a breakpoint and
// a Rewrite rule with the same conditions cannot disagree. body is the
// captured preview of the phase being inspected.
func (r BreakpointRule) matches(phase string, req *http.Request, body []byte) bool {
	if !r.Enabled || (r.Phase != BreakBoth && string(r.Phase) != phase) {
		return false
	}
	// "both" means the two HTTP halves, not "every phase": a WebSocket frame
	// must only be paused by an explicit frame rule.
	if phase == "frame" && r.Phase != BreakFrame {
		return false
	}
	return r.matchCondition().matchesInput(ruleMatchInput{
		host: req.Host, path: req.URL.RequestURI(), method: req.Method,
		header: req.Header, body: body,
	})
}

// matchesPotential is the pre-check used before a response body is buffered.
// Body conditions are unknown at that point, so they are treated as a
// possible match (never a false negative) and decided in Intercept.
func (r BreakpointRule) matchesPotential(phase string, req *http.Request) bool {
	if !r.Enabled || (r.Phase != BreakBoth && string(r.Phase) != phase) {
		return false
	}
	// A negated condition whose body part is unknown can become true for
	// either body value, so it is always a potential match.
	if r.Negate && r.Body != "" {
		return true
	}
	m := r.matchCondition()
	m.Body = ""
	return m.matchesInput(ruleMatchInput{
		host: req.Host, path: req.URL.RequestURI(), method: req.Method,
		header: req.Header,
	})
}

// BreakEdit carries the operator's changes. BodyEdited distinguishes "leave
// the original stream untouched" from "replace it with Body": a paused
// request may be streaming a body much larger than the captured preview, and
// simply echoing the preview back must not truncate what the origin receives.
type BreakEdit struct {
	Method     string
	URL        string
	Headers    []Header
	Body       []byte
	BodyEdited bool
	Status     int
	Reason     string
}

// PendingBreak is the GUI-facing snapshot of one paused exchange.
type PendingBreak struct {
	ID       string
	RuleID   string
	RuleName string
	RecordID int
	Phase    string
	At       time.Time
	Method   string
	URL      string
	Headers  []Header
	Body     string
	Status   int
	Reason   string
}

type breakResult struct {
	action BreakAction
	edit   BreakEdit
}

type pendingBreak struct {
	info   PendingBreak
	result chan breakResult
}

// BreakpointManager holds the breakpoint list and the currently paused
// exchanges. Intercept blocks the calling proxy goroutine (never the GUI
// thread) until Resolve or the timeout fires; a timed-out exchange continues
// unmodified so a stale breakpoint can never wedge the proxy.
type BreakpointManager struct {
	mu      sync.RWMutex
	rules   []BreakpointRule
	pending map[string]*pendingBreak
	nextID  int
	path    string
	timeout time.Duration
	changed chan struct{}
	closed  bool
}

func NewBreakpointManager() *BreakpointManager {
	return &BreakpointManager{
		pending: make(map[string]*pendingBreak),
		timeout: 30 * time.Second,
		changed: make(chan struct{}, 1),
	}
}

// Changes yields at most one pending notification, like Store.Changed.
func (m *BreakpointManager) Changes() <-chan struct{} { return m.changed }

func (m *BreakpointManager) signal() {
	select {
	case m.changed <- struct{}{}:
	default:
	}
}

func (m *BreakpointManager) SetTimeout(d time.Duration) {
	if d <= 0 {
		d = 30 * time.Second
	}
	m.mu.Lock()
	m.timeout = d
	m.mu.Unlock()
}

func (m *BreakpointManager) Timeout() time.Duration {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.timeout
}

func (m *BreakpointManager) SetPath(path string) error {
	m.mu.Lock()
	m.path = path
	m.mu.Unlock()
	if path == "" {
		return nil
	}
	return m.Load(path)
}

// Path returns the persistence file, mirroring RuleSet.Path so callers can
// verify or reload a stored breakpoint list without knowing the internals.
func (m *BreakpointManager) Path() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.path
}

func (m *BreakpointManager) Load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取断点文件失败: %w", err)
	}
	var rules []BreakpointRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("解析断点文件失败: %w", err)
	}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return fmt.Errorf("第 %d 条断点无效: %w", i+1, err)
		}
	}
	m.mu.Lock()
	m.rules = rules
	// nextID must advance past the loaded IDs. Otherwise the first rule added
	// after a restart gets bp-1 and Upsert silently replaces the existing
	// bp-1 instead of appending a new breakpoint.
	maxID := 0
	for _, r := range rules {
		if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "bp-")); err == nil && n > maxID {
			maxID = n
		}
	}
	if maxID > m.nextID {
		m.nextID = maxID
	}
	m.mu.Unlock()
	m.signal()
	return nil
}

func (m *BreakpointManager) Save() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.saveLocked()
}

func (m *BreakpointManager) saveLocked() error {
	if m.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(m.rules, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化断点失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(m.path), 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(m.path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("写入断点文件失败: %w", err)
	}
	return nil
}

func (m *BreakpointManager) List() []BreakpointRule {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]BreakpointRule, len(m.rules))
	for i := range m.rules {
		out[i] = cloneBreakpointRule(m.rules[i])
	}
	return out
}

func (m *BreakpointManager) Upsert(r BreakpointRule) (BreakpointRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		r.Name = "断点"
	}
	if err := r.Validate(); err != nil {
		return BreakpointRule{}, err
	}
	r = cloneBreakpointRule(r)
	m.mu.Lock()
	if r.ID == "" {
		m.nextID++
		r.ID = fmt.Sprintf("bp-%d", m.nextID)
	}
	found := false
	for i := range m.rules {
		if m.rules[i].ID == r.ID {
			m.rules[i] = r
			found = true
			break
		}
	}
	if !found {
		m.rules = append(m.rules, r)
	}
	err := m.saveLocked()
	m.mu.Unlock()
	m.signal()
	return r, err
}

func (m *BreakpointManager) Remove(id string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules = append(m.rules[:i], m.rules[i+1:]...)
			return true, m.saveLocked()
		}
	}
	return false, nil
}

func (m *BreakpointManager) SetEnabled(id string, on bool) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.rules {
		if m.rules[i].ID == id {
			m.rules[i].Enabled = on
			return true, m.saveLocked()
		}
	}
	return false, nil
}

// PendingList returns detached snapshots ordered oldest first.
func (m *BreakpointManager) PendingList() []PendingBreak {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PendingBreak, 0, len(m.pending))
	for _, p := range m.pending {
		info := p.info
		info.Headers = append([]Header(nil), p.info.Headers...)
		out = append(out, info)
	}
	sortPending(out)
	return out
}

func sortPending(out []PendingBreak) {
	// Stable insertion order is nicer in the UI than map iteration order.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j].At.Before(out[j-1].At); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
}

func (m *BreakpointManager) PendingCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.pending)
}

// Resolve applies an operator decision. It returns false when the pending
// exchange no longer exists (timed out, already resolved, or proxy stopped).
func (m *BreakpointManager) Resolve(id string, action BreakAction, edit BreakEdit) bool {
	m.mu.Lock()
	p, ok := m.pending[id]
	if ok {
		delete(m.pending, id)
	}
	m.mu.Unlock()
	if !ok {
		return false
	}
	if action != BreakDrop {
		action = BreakContinue
	}
	p.result <- breakResult{action: action, edit: edit}
	close(p.result)
	m.signal()
	return true
}

// Reopen makes the manager usable again after Close(). Proxy.Stop closes it
// to unblock paused handlers, but the GUI's start/stop toggle can call Start()
// afterwards; without Reopen every breakpoint rule would silently stop firing
// for the rest of the process. Rules, persistence path, timeout and nextID
// are kept so the operator's configuration and pause IDs survive a restart.
func (m *BreakpointManager) Reopen() {
	m.mu.Lock()
	m.closed = false
	m.mu.Unlock()
	m.signal()
}

// Close releases every paused exchange. Stop() calls it so proxy shutdown
// cannot leave HTTP handlers blocked forever.
func (m *BreakpointManager) Close() {
	m.mu.Lock()
	m.closed = true
	all := m.pending
	m.pending = make(map[string]*pendingBreak)
	m.mu.Unlock()
	for _, p := range all {
		select {
		case p.result <- breakResult{action: BreakContinue}:
		default:
		}
		close(p.result)
	}
	m.signal()
}

// Intercept pauses an exchange when a rule matches. req is the outbound
// request (already cloned); resp is nil on the request phase. The returned
// name is empty when no breakpoint fired, in which case the call is cheap and
// never blocks.
func (m *BreakpointManager) Intercept(phase string, recordID int, req *http.Request, resp *http.Response, preview []byte) (BreakEdit, BreakAction, string) {
	if m == nil {
		return BreakEdit{}, BreakContinue, ""
	}
	m.mu.Lock()
	var matched *BreakpointRule
	for i := range m.rules {
		if m.rules[i].matches(phase, req, preview) {
			r := m.rules[i]
			matched = &r
			break
		}
	}
	if matched == nil || m.closed {
		m.mu.Unlock()
		return BreakEdit{}, BreakContinue, ""
	}
	timeout := m.timeout
	m.mu.Unlock() // pauseAndWait takes the lock again to publish the pending entry
	body := append([]byte(nil), preview...)
	info := PendingBreak{
		RuleID: matched.ID, RuleName: matched.Name,
		RecordID: recordID, Phase: phase, At: time.Now(),
		Method: req.Method, URL: req.URL.String(), Body: string(body),
	}
	if phase == "request" {
		info.Headers = flattenHeaders(req.Header)
	} else if resp != nil {
		info.Status = resp.StatusCode
		info.Reason = http.StatusText(resp.StatusCode)
		info.Headers = flattenHeaders(resp.Header)
	}
	edit, action, timedOut := m.pauseAndWait(info, timeout)
	name := matched.Name
	if timedOut {
		name += "（超时自动放行）"
	}
	return edit, action, name
}

// pauseAndWait publishes one pending exchange and blocks the calling proxy
// goroutine until the operator resolves it or the timeout fires. Both HTTP
// and WebSocket breakpoints share it, so the paused view, Resolve, Close and
// the timeout semantics can never drift between phases.
func (m *BreakpointManager) pauseAndWait(info PendingBreak, timeout time.Duration) (BreakEdit, BreakAction, bool) {
	m.mu.Lock()
	m.nextID++
	id := fmt.Sprintf("pause-%d", m.nextID)
	info.ID = id
	p := &pendingBreak{info: info, result: make(chan breakResult, 1)}
	m.pending[id] = p
	m.mu.Unlock()
	m.signal()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case res := <-p.result:
		if res.action != BreakDrop {
			res.action = BreakContinue
		}
		return res.edit, res.action, false
	case <-timer.C:
		m.mu.Lock()
		if _, ok := m.pending[id]; ok {
			delete(m.pending, id)
			m.signal()
		}
		m.mu.Unlock()
		return BreakEdit{}, BreakContinue, true
	}
}

// hasFrameRule is a cheap pre-check so connections without frame breakpoints
// never buffer a frame or take the manager's lock on the hot path.
func (m *BreakpointManager) hasFrameRule() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for i := range m.rules {
		if m.rules[i].Enabled && m.rules[i].Phase == BreakFrame {
			return true
		}
	}
	return false
}

// InterceptFrame pauses one WebSocket frame. The frame payload becomes the
// editable body of the paused view; a dropped frame is never forwarded.
func (m *BreakpointManager) InterceptFrame(recordID int, req *http.Request, payload []byte, direction string, opcode uint8) ([]byte, BreakAction, string) {
	if m == nil {
		return payload, BreakContinue, ""
	}
	m.mu.Lock()
	var matched *BreakpointRule
	for i := range m.rules {
		r := m.rules[i]
		if !r.matches("frame", req, payload) {
			continue
		}
		d := strings.ToLower(strings.TrimSpace(r.Direction))
		if d != "" && d != "both" && d != direction {
			continue
		}
		if r.Opcode != 0 && r.Opcode != int(opcode) {
			continue
		}
		matched = &r
		break
	}
	closed, timeout := m.closed, m.timeout
	m.mu.Unlock()
	if matched == nil || closed {
		return payload, BreakContinue, ""
	}
	info := PendingBreak{
		RuleID: matched.ID, RuleName: matched.Name,
		RecordID: recordID, Phase: "frame", At: time.Now(),
		Method: "WS", URL: fmt.Sprintf("%s · %s · opcode %d", req.Host, direction, opcode),
		Body: string(payload),
	}
	edit, action, timedOut := m.pauseAndWait(info, timeout)
	name := matched.Name
	if timedOut {
		name += "（超时自动放行）"
	}
	if action == BreakDrop {
		return payload, BreakDrop, name
	}
	if edit.BodyEdited {
		return append([]byte(nil), edit.Body...), BreakContinue, name
	}
	return payload, BreakContinue, name
}

// applyRequestEdit mutates the outbound request after a pause. Only fields
// the operator actually changed are touched; an untouched body keeps the
// original streaming reader.
func applyRequestEdit(req *http.Request, edit BreakEdit) {
	if m := strings.TrimSpace(edit.Method); m != "" {
		req.Method = m
	}
	if u := strings.TrimSpace(edit.URL); u != "" {
		if parsed, err := http.NewRequest(req.Method, u, nil); err == nil && parsed.URL != nil {
			req.URL.Scheme = parsed.URL.Scheme
			req.URL.Host = parsed.URL.Host
			req.URL.Path = parsed.URL.Path
			req.URL.RawPath = parsed.URL.RawPath
			req.URL.RawQuery = parsed.URL.RawQuery
			if parsed.URL.Host != "" {
				req.Host = parsed.URL.Host
			}
		}
	}
	if edit.Headers != nil {
		h := make(http.Header)
		for _, pair := range edit.Headers {
			k := strings.TrimSpace(pair.Key)
			if k == "" || strings.ContainsAny(k, " \t\r\n:") {
				continue
			}
			if strings.ContainsAny(pair.Value, "\r\n") {
				continue
			}
			h.Add(k, pair.Value)
		}
		req.Header = h
	}
	if edit.BodyEdited {
		body := append([]byte(nil), edit.Body...)
		req.Body = io.NopCloser(bytes.NewReader(body))
		req.ContentLength = int64(len(body))
		req.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	}
}

// applyResponseEdit mutates an upstream response after a pause. When the body
// is edited the response is re-buffered so Content-Length stays correct.
func applyResponseEdit(resp *http.Response, edit BreakEdit) {
	if edit.Status >= 100 && edit.Status <= 599 {
		resp.StatusCode = edit.Status
		resp.Status = fmt.Sprintf("%d %s", edit.Status, http.StatusText(edit.Status))
	}
	if edit.Reason != "" {
		resp.Status = fmt.Sprintf("%d %s", resp.StatusCode, edit.Reason)
	}
	if edit.Headers != nil {
		h := make(http.Header)
		for _, pair := range edit.Headers {
			k := strings.TrimSpace(pair.Key)
			if k == "" || strings.ContainsAny(k, " \t\r\n:") {
				continue
			}
			if strings.ContainsAny(pair.Value, "\r\n") {
				continue
			}
			h.Add(k, pair.Value)
		}
		resp.Header = h
	}
	if edit.BodyEdited {
		body := append([]byte(nil), edit.Body...)
		_ = resp.Body.Close()
		resp.Body = io.NopCloser(bytes.NewReader(body))
		resp.ContentLength = int64(len(body))
		resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
		resp.TransferEncoding = nil
	}
}

// Replace installs a whole validated breakpoint list. Like Load it rebuilds
// nextID from the supplied IDs, and it signals the GUI so the paused view
// reflects the new set immediately.
func (m *BreakpointManager) Replace(rules []BreakpointRule) error {
	out := make([]BreakpointRule, len(rules))
	for i := range rules {
		out[i] = cloneBreakpointRule(rules[i])
	}
	maxID := 0
	for i := range out {
		if err := out[i].Validate(); err != nil {
			return fmt.Errorf("第 %d 条断点无效: %w", i+1, err)
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(out[i].ID, "bp-")); err == nil && n > maxID {
			maxID = n
		}
	}
	m.mu.Lock()
	prev, prevNext := m.rules, m.nextID
	m.rules = out
	if maxID > m.nextID {
		m.nextID = maxID
	}
	err := m.saveLocked()
	if err != nil {
		m.rules, m.nextID = prev, prevNext
	}
	m.mu.Unlock()
	m.signal()
	return err
}
