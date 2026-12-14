package capture

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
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
	"sync/atomic"
	"time"

	"github.com/dop251/goja"
)

// ScriptRule is a sandboxed JavaScript rule. Source defines onRequest(ctx)
// and/or onResponse(ctx) hooks; Match uses the same declarative conditions as
// Rule so a script can be scoped without putting an if-statement in every
// hook. Scripts run in list order inside the normal exchange pipeline, after
// declarative rules and before breakpoints.
type ScriptRule struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Enabled   bool      `json:"enabled"`
	Match     RuleMatch `json:"match"`
	Source    string    `json:"source"`
	TimeoutMS int       `json:"timeout_ms,omitempty"`
}

const (
	maxScriptSource   = 64 * 1024
	maxScriptPrograms = 64
	maxScriptTimeout  = 2000
	defaultScriptWait = 100 * time.Millisecond
	maxScriptLogs     = 200
	maxScriptMessage  = 512
	maxScripts        = 32
	maxScriptName     = 128
)

var scriptHookPattern = regexp.MustCompile(`\bon(Request|Response)\b`)

func (r ScriptRule) Validate() error {
	// Name is echoed into the X-Proxyware-Script response header and the
	// script log, so control-plane input must not be able to inject CRLF.
	if len(r.Name) > maxScriptName || strings.ContainsAny(r.Name, "\r\n\x00") {
		return fmt.Errorf("脚本名称过长或含有控制字符")
	}
	if len(r.Source) > maxScriptSource {
		return fmt.Errorf("脚本源码过长（%d > %d）", len(r.Source), maxScriptSource)
	}
	if strings.TrimSpace(r.Source) == "" {
		return fmt.Errorf("脚本源码为空")
	}
	if !scriptHookPattern.MatchString(r.Source) {
		return fmt.Errorf("脚本需要 onRequest(ctx) 或 onResponse(ctx) 钩子")
	}
	if r.TimeoutMS < 0 || r.TimeoutMS > maxScriptTimeout {
		return fmt.Errorf("脚本超时 %dms 超出 0-%dms 范围", r.TimeoutMS, maxScriptTimeout)
	}
	if _, err := compiledScript(r.Source); err != nil {
		return fmt.Errorf("脚本语法错误: %w", err)
	}
	return r.Match.validate()
}

func (r ScriptRule) timeout() time.Duration {
	if r.TimeoutMS <= 0 {
		return defaultScriptWait
	}
	return time.Duration(r.TimeoutMS) * time.Millisecond
}

func cloneScript(r ScriptRule) ScriptRule {
	r.Match.Headers = cloneStringMap(r.Match.Headers)
	return r
}

type scriptProgram struct {
	prog *goja.Program
	err  error
}

// scriptPrograms caches compiled programs by source hash. A hot proxy runs a
// script on every exchange, and compiling JavaScript on the request path is
// far more expensive than executing a cached, immutable Program.
var scriptPrograms sync.Map // sha256 hex -> *scriptProgram
var scriptProgramCount atomic.Int64

func compiledScript(src string) (*goja.Program, error) {
	sum := sha256.Sum256([]byte(src))
	key := hex.EncodeToString(sum[:])
	if v, ok := scriptPrograms.Load(key); ok {
		e := v.(*scriptProgram)
		return e.prog, e.err
	}
	prog, err := goja.Compile("proxyware-script.js", src, false)
	entry := &scriptProgram{prog: prog, err: err}
	actual, loaded := scriptPrograms.LoadOrStore(key, entry)
	if !loaded && scriptProgramCount.Add(1) > maxScriptPrograms {
		// A long editing session must not accumulate one compiled program
		// per discarded draft. Evicting the newest entry still returns it
		// to this caller, so eviction never causes a second compile.
		scriptPrograms.Delete(key)
		scriptProgramCount.Add(-1)
	}
	e := actual.(*scriptProgram)
	return e.prog, e.err
}

// ScriptLogEntry is one console line or runtime error from a script. Keeping
// them in a bounded ring makes scripting observable without letting a
// console.log in a hot hook grow the process heap without limit.
type ScriptLogEntry struct {
	At      time.Time `json:"at"`
	Script  string    `json:"script"`
	Phase   string    `json:"phase"`
	Level   string    `json:"level"`
	Message string    `json:"message"`
}

// ScriptStats is the control plane's view of the scripting engine.
type ScriptStats struct {
	Runs      uint64 `json:"runs"`
	Errors    uint64 `json:"errors"`
	Mocks     uint64 `json:"mocks"`
	Logs      int    `json:"logs"`
	LastError string `json:"last_error,omitempty"`
}

// ScriptManager owns the ordered, persisted script list, its execution log
// and the runtime counters. Apply runs on proxy goroutines while editors
// replace the list, so every accessor takes the lock and returns copies.
type ScriptManager struct {
	mu     sync.RWMutex
	rules  []ScriptRule
	path   string
	nextID int

	logMu   sync.Mutex
	logs    []ScriptLogEntry
	lastErr string

	runs  atomic.Uint64
	errs  atomic.Uint64
	mocks atomic.Uint64
}

func NewScriptManager() *ScriptManager { return &ScriptManager{} }

func (m *ScriptManager) SetPath(path string) error {
	m.mu.Lock()
	m.path = path
	m.mu.Unlock()
	if path == "" {
		return nil
	}
	return m.Load(path)
}

func (m *ScriptManager) Path() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.path
}

func (m *ScriptManager) Load(path string) error {
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取脚本文件失败: %w", err)
	}
	var rules []ScriptRule
	if err := json.Unmarshal(data, &rules); err != nil {
		return fmt.Errorf("解析脚本文件失败: %w", err)
	}
	return m.Replace(rules)
}

func (m *ScriptManager) List() []ScriptRule {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]ScriptRule, len(m.rules))
	for i := range m.rules {
		out[i] = cloneScript(m.rules[i])
	}
	return out
}

func (m *ScriptManager) Logs() []ScriptLogEntry {
	m.logMu.Lock()
	defer m.logMu.Unlock()
	return append([]ScriptLogEntry(nil), m.logs...)
}

func (m *ScriptManager) Stats() ScriptStats {
	m.logMu.Lock()
	last, n := m.lastErr, len(m.logs)
	m.logMu.Unlock()
	return ScriptStats{
		Runs: m.runs.Load(), Errors: m.errs.Load(), Mocks: m.mocks.Load(),
		Logs: n, LastError: last,
	}
}

func (m *ScriptManager) log(script, phase, level, message string) {
	if len(message) > maxScriptMessage {
		message = message[:maxScriptMessage] + "…"
	}
	m.logMu.Lock()
	m.logs = append(m.logs, ScriptLogEntry{
		At: time.Now(), Script: script, Phase: phase, Level: level, Message: message,
	})
	if len(m.logs) > maxScriptLogs {
		m.logs = append([]ScriptLogEntry(nil), m.logs[len(m.logs)-maxScriptLogs:]...)
	}
	if level == "error" {
		m.lastErr = script + ": " + message
	}
	m.logMu.Unlock()
}

func (m *ScriptManager) Upsert(r ScriptRule) (ScriptRule, error) {
	if strings.TrimSpace(r.Name) == "" {
		r.Name = "script"
	}
	if err := r.Validate(); err != nil {
		return ScriptRule{}, err
	}
	r = cloneScript(r)
	m.mu.Lock()
	if len(m.rules) >= maxScripts && r.ID == "" {
		m.mu.Unlock()
		return ScriptRule{}, fmt.Errorf("脚本数量已达上限 %d", maxScripts)
	}
	if r.ID == "" {
		for {
			m.nextID++
			r.ID = fmt.Sprintf("script-%d", m.nextID)
			occupied := false
			for i := range m.rules {
				if m.rules[i].ID == r.ID {
					occupied = true
					break
				}
			}
			if !occupied {
				break
			}
		}
	} else if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "script-")); err == nil && n > m.nextID {
		m.nextID = n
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
	if err != nil {
		return ScriptRule{}, err
	}
	return r, nil
}

func (m *ScriptManager) Remove(id string) (bool, error) {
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

func (m *ScriptManager) SetEnabled(id string, on bool) (bool, error) {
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

func (m *ScriptManager) Replace(rules []ScriptRule) error {
	if len(rules) > maxScripts {
		return fmt.Errorf("脚本数量过多（%d > %d）", len(rules), maxScripts)
	}
	out := make([]ScriptRule, len(rules))
	maxID := 0
	for i := range rules {
		r := cloneScript(rules[i])
		if err := r.Validate(); err != nil {
			return fmt.Errorf("第 %d 条脚本无效: %w", i+1, err)
		}
		if n, err := strconv.Atoi(strings.TrimPrefix(r.ID, "script-")); err == nil && n > maxID {
			maxID = n
		}
		out[i] = r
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
	return err
}

func (m *ScriptManager) Save() error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.saveLocked()
}

func (m *ScriptManager) saveLocked() error {
	path := m.path
	if path == "" {
		return nil
	}
	data, err := json.MarshalIndent(m.rules, "", "  ")
	if err != nil {
		return fmt.Errorf("序列化脚本失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0644); err != nil {
		return fmt.Errorf("写入脚本文件失败: %w", err)
	}
	return nil
}

// scriptOutcome carries a synthesised response (ctx.mock) and the names of
// scripts that fired. Logs go straight to the manager's bounded ring.
type scriptOutcome struct {
	resp *http.Response
	hits []string
	// response carries scripts whose onRequest hook already fired and that
	// also define onResponse. A request-side rewrite can change the URL, so
	// re-matching only against the rewritten request would silently drop the
	// paired response hook of the very same script.
	response []ScriptRule
}

func (m *ScriptManager) potential(phase string, req *http.Request, body []byte) []ScriptRule {
	if m == nil {
		return nil
	}
	var out []ScriptRule
	for _, r := range m.List() {
		if !r.Enabled || !scriptHookPattern.MatchString(r.Source) {
			continue
		}
		if !r.Match.matches(req, body) {
			continue
		}
		if !hasScriptHook(r.Source, phase) {
			continue
		}
		out = append(out, r)
	}
	return out
}

var scriptHookNames = map[string]string{"request": "onRequest", "response": "onResponse"}

// Hooks are matched on every exchange. Compile their patterns once instead
// of building a regexp per request per script.
var scriptHookChecks = map[string]*regexp.Regexp{
	"request":  regexp.MustCompile(`\bonRequest\b`),
	"response": regexp.MustCompile(`\bonResponse\b`),
}

func hasScriptHook(src, phase string) bool {
	re := scriptHookChecks[phase]
	return re != nil && re.MatchString(src)
}

// hasResponseScript is a cheap check used before buffering a response body:
// without it every upstream reply would pay a read+rewrap even when no script
// has an onResponse hook.
func (m *ScriptManager) hasResponseScript(req *http.Request) bool {
	return len(m.potential("response", req, nil)) > 0
}

// applyRequest runs onRequest hooks on the outbound clone. body is the
// capture preview; trunc means the live request stream extended past that
// preview, in which case body rewrites are refused instead of silently
// truncating what the origin receives.
func (m *ScriptManager) applyRequest(req *http.Request, body []byte, trunc bool) *scriptOutcome {
	var out scriptOutcome
	for _, r := range m.potential("request", req, body) {
		st := &scriptState{
			m: m, script: r.Name, phase: "request", req: req,
			reqBody: body, allowBody: !trunc, out: &out,
		}
		st.run(r)
		out.hits = append(out.hits, r.Name)
		if hasScriptHook(r.Source, "response") {
			out.response = append(out.response, r)
		}
		if out.resp != nil {
			break
		}
	}
	return &out
}

// applyResponse runs onResponse hooks. The caller has already buffered a
// capped preview and passed it back through a MultiReader; allowBody is false
// when that preview was truncated, so no script can replace a body it cannot
// see in full. closeBody releases the real upstream reader if a script takes
// over the body.
func (m *ScriptManager) applyResponse(req *http.Request, resp *http.Response, preview []byte, allowBody bool, closeBody func(), pending []ScriptRule) *scriptOutcome {
	var out scriptOutcome
	rules := m.potential("response", req, nil)
	seen := make(map[string]bool, len(rules))
	current := make(map[string]ScriptRule)
	for _, r := range m.List() {
		current[r.ID+"\x00"+r.Name] = r
	}
	for _, r := range rules {
		seen[r.ID+"\x00"+r.Name] = true
	}
	for _, r := range pending {
		key := r.ID + "\x00" + r.Name
		// The list may have changed between the request and response halves.
		// Re-read the live rule so disabling or editing a script takes
		// effect immediately instead of replaying a stale copy.
		live, ok := current[key]
		if !ok || !live.Enabled || !hasScriptHook(live.Source, "response") {
			continue
		}
		if !seen[key] {
			seen[key] = true
			rules = append(rules, live)
		}
	}
	for _, r := range rules {
		st := &scriptState{
			m: m, script: r.Name, phase: "response", req: req, resp: resp,
			respBody: preview, allowBody: allowBody, closeBody: closeBody, out: &out,
		}
		st.run(r)
		out.hits = append(out.hits, r.Name)
		if out.resp != nil {
			break
		}
	}
	return &out
}

// scriptState is the per-execution JS context. A fresh state and a fresh
// goja.Runtime per hook means one request can never observe another's globals.
type scriptState struct {
	m         *ScriptManager
	script    string
	phase     string
	req       *http.Request
	resp      *http.Response
	reqBody   []byte
	respBody  []byte
	allowBody bool
	closeBody func()
	out       *scriptOutcome
}

func (st *scriptState) note(level, msg string) {
	st.m.log(st.script, st.phase, level, msg)
}

func (st *scriptState) errorf(format string, args ...any) {
	st.m.errs.Add(1)
	st.note("error", fmt.Sprintf(format, args...))
}

// object builds the ctx value. Native goja.FunctionCall callbacks keep the
// argument conversion explicit, so a JS typo becomes a logged error instead
// of a panic on a proxy goroutine.
func (st *scriptState) object(vm *goja.Runtime) *goja.Object {
	obj := vm.NewObject()
	set := func(k string, v any) { _ = obj.Set(k, v) }
	set("phase", st.phase)
	set("method", st.req.Method)
	set("host", st.req.Host)
	set("path", st.req.URL.RequestURI())
	set("url", st.req.URL.String())
	set("scheme", st.req.URL.Scheme)
	set("requestBody", string(st.reqBody))
	set("headers", headerSnapshot(st.req.Header))
	if st.resp != nil {
		set("status", st.resp.StatusCode)
		set("responseBody", string(st.respBody))
		set("respHeaders", headerSnapshot(st.resp.Header))
	}
	arg := func(c goja.FunctionCall, i int) string {
		if i >= len(c.Arguments) {
			return ""
		}
		return c.Arguments[i].String()
	}
	set("header", func(c goja.FunctionCall) goja.Value {
		return vm.ToValue(st.req.Header.Get(arg(c, 0)))
	})
	set("setHeader", func(c goja.FunctionCall) goja.Value {
		k := arg(c, 0)
		if k == "" || strings.ContainsAny(k, " \t\r\n:") {
			st.errorf("请求头名称 %q 不合法", k)
			return goja.Undefined()
		}
		st.req.Header.Set(k, arg(c, 1))
		return goja.Undefined()
	})
	set("delHeader", func(c goja.FunctionCall) goja.Value {
		st.req.Header.Del(arg(c, 0))
		return goja.Undefined()
	})
	set("setMethod", func(c goja.FunctionCall) goja.Value {
		if v := strings.TrimSpace(arg(c, 0)); v != "" {
			st.req.Method = strings.ToUpper(v)
		}
		return goja.Undefined()
	})
	set("setPath", func(c goja.FunctionCall) goja.Value {
		path := arg(c, 0)
		if !strings.HasPrefix(path, "/") {
			path = "/" + path
		}
		u := *st.req.URL
		u.Path, u.RawPath, u.RawQuery = path, "", ""
		if i := strings.IndexByte(path, '?'); i >= 0 {
			u.Path, u.RawQuery = path[:i], path[i+1:]
		}
		st.req.URL = &u
		return goja.Undefined()
	})
	set("setRequestBody", func(c goja.FunctionCall) goja.Value {
		if st.phase != "request" || !st.allowBody {
			st.errorf("请求体超过捕获预览上限，脚本不能安全改写")
			return goja.Undefined()
		}
		body := arg(c, 0)
		st.req.Body = io.NopCloser(strings.NewReader(body))
		st.req.ContentLength = int64(len(body))
		st.req.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return goja.Undefined()
	})
	set("respHeader", func(c goja.FunctionCall) goja.Value {
		if st.resp == nil {
			return goja.Undefined()
		}
		return vm.ToValue(st.resp.Header.Get(arg(c, 0)))
	})
	set("setRespHeader", func(c goja.FunctionCall) goja.Value {
		if st.resp == nil {
			return goja.Undefined()
		}
		k := arg(c, 0)
		if k == "" || strings.ContainsAny(k, " \t\r\n:") {
			st.errorf("响应头名称 %q 不合法", k)
			return goja.Undefined()
		}
		st.resp.Header.Set(k, arg(c, 1))
		return goja.Undefined()
	})
	set("delRespHeader", func(c goja.FunctionCall) goja.Value {
		if st.resp != nil {
			st.resp.Header.Del(arg(c, 0))
		}
		return goja.Undefined()
	})
	set("setStatus", func(c goja.FunctionCall) goja.Value {
		if st.resp == nil {
			return goja.Undefined()
		}
		n := int(c.Argument(0).ToInteger())
		if n < 100 || n > 599 {
			st.errorf("响应状态码 %d 不在 100-599 范围内", n)
			return goja.Undefined()
		}
		st.resp.StatusCode = n
		st.resp.Status = fmt.Sprintf("%d %s", n, http.StatusText(n))
		return goja.Undefined()
	})
	set("setResponseBody", func(c goja.FunctionCall) goja.Value {
		if st.resp == nil || !st.allowBody {
			st.errorf("响应体超过捕获预览上限，脚本不能安全改写")
			return goja.Undefined()
		}
		body := arg(c, 0)
		if st.closeBody != nil {
			st.closeBody()
			st.closeBody = nil
		}
		st.resp.Body = io.NopCloser(strings.NewReader(body))
		st.resp.ContentLength = int64(len(body))
		st.resp.TransferEncoding = nil
		st.resp.Header.Del("Transfer-Encoding")
		st.resp.Header.Set("Content-Length", strconv.Itoa(len(body)))
		return goja.Undefined()
	})
	set("mock", func(c goja.FunctionCall) goja.Value {
		if st.out.resp != nil || (st.phase == "response" && !st.allowBody) {
			if st.phase == "response" && !st.allowBody {
				st.errorf("响应体超过捕获预览上限，脚本不能安全 mock")
			}
			return goja.Undefined()
		}
		spec := mockSpec(c.Argument(0))
		if err := spec.Validate(); err != nil {
			st.errorf("ctx.mock 参数无效：%v", err)
			return goja.Undefined()
		}
		if spec.Headers == nil {
			spec.Headers = map[string]string{}
		}
		spec.Headers["X-Proxyware-Script"] = st.script
		if st.phase == "response" && st.closeBody != nil {
			st.closeBody()
			st.closeBody = nil
		}
		st.out.resp = mockResponse(spec)
		st.m.mocks.Add(1)
		st.note("info", fmt.Sprintf("mock %d · %d 字节", st.out.resp.StatusCode, len(spec.Body)))
		return goja.Undefined()
	})
	set("log", func(c goja.FunctionCall) goja.Value {
		st.note("info", arg(c, 0))
		return goja.Undefined()
	})
	return obj
}

func headerSnapshot(h http.Header) map[string]string {
	out := make(map[string]string, len(h))
	for k, vs := range h {
		if len(vs) > 0 {
			out[k] = vs[0]
		}
	}
	return out
}

// mockSpec converts the JS argument of ctx.mock() into the same spec the
// declarative mock system uses. An object body is JSON-encoded so scripts can
// write ctx.mock({body: {ok: true}}) without stringifying by hand.
func mockSpec(v goja.Value) MockResponse {
	var spec MockResponse
	if v == nil || goja.IsUndefined(v) || goja.IsNull(v) {
		return spec
	}
	m, ok := v.Export().(map[string]interface{})
	if !ok {
		return spec
	}
	num := func(k string) int {
		if f, ok := m[k].(float64); ok {
			return int(f)
		}
		if n, ok := m[k].(int64); ok {
			return int(n)
		}
		return 0
	}
	str := func(keys ...string) string {
		for _, k := range keys {
			if s, ok := m[k].(string); ok {
				return s
			}
		}
		return ""
	}
	spec.Status = num("status")
	spec.DelayMS = num("delay_ms")
	if spec.DelayMS == 0 {
		spec.DelayMS = num("delayMS")
	}
	spec.ContentType = str("content_type", "contentType")
	if body, ok := m["body"]; ok {
		switch b := body.(type) {
		case string:
			spec.Body = b
		default:
			if data, err := json.Marshal(b); err == nil {
				spec.Body = string(data)
				if spec.ContentType == "" {
					spec.ContentType = "application/json; charset=utf-8"
				}
			}
		}
	}
	if hs, ok := m["headers"].(map[string]interface{}); ok {
		spec.Headers = make(map[string]string, len(hs))
		for k, v := range hs {
			spec.Headers[k] = fmt.Sprint(v)
		}
	}
	return spec
}

// run executes one hook in a fresh goja.Runtime. Compile errors were already
// rejected by Validate, but a program can still be evicted from the cache or
// fail at runtime; every failure is logged and the exchange continues with
// the unmodified traffic (fail-open), never with a half-applied edit.
func (st *scriptState) run(r ScriptRule) {
	prog, err := compiledScript(r.Source)
	if err != nil {
		st.errorf("脚本编译失败：%v", err)
		return
	}
	vm := goja.New()
	ctx := st.object(vm)
	_ = vm.Set("ctx", ctx)
	_ = vm.Set("console", map[string]interface{}{
		"log":   func(c goja.FunctionCall) goja.Value { return st.console("info", c) },
		"info":  func(c goja.FunctionCall) goja.Value { return st.console("info", c) },
		"warn":  func(c goja.FunctionCall) goja.Value { return st.console("warn", c) },
		"error": func(c goja.FunctionCall) goja.Value { return st.console("error", c) },
	})
	st.m.runs.Add(1)
	defer func() {
		if rec := recover(); rec != nil {
			st.errorf("脚本执行崩溃：%v", rec)
		}
	}()
	timer := time.AfterFunc(r.timeout(), func() { vm.Interrupt("脚本执行超时") })
	defer timer.Stop()
	if _, err := vm.RunProgram(prog); err != nil {
		st.errorf("脚本加载失败：%v", err)
		return
	}
	hook := scriptHookNames[st.phase]
	fn := vm.Get(hook)
	callable, ok := goja.AssertFunction(fn)
	if !ok {
		return
	}
	_, err = callable(goja.Undefined(), ctx)
	vm.ClearInterrupt()
	if err != nil {
		st.errorf("%s 执行失败：%v", hook, err)
	}
}

func (st *scriptState) console(level string, c goja.FunctionCall) goja.Value {
	var parts []string
	for _, a := range c.Arguments {
		if goja.IsUndefined(a) || goja.IsNull(a) {
			parts = append(parts, "null")
		} else {
			parts = append(parts, a.String())
		}
	}
	st.note(level, strings.Join(parts, " "))
	if level == "error" {
		st.m.errs.Add(1)
	}
	return goja.Undefined()
}

// ApplyTunnel runs request hooks against an opaque CONNECT handshake. Only
// ctx.mock() has a meaningful tunnel effect: the handshake headers are not
// forwarded to the origin, so a header rewrite there would be a silent no-op.
// The script gets a clone precisely so that cannot leak into the record.
func (m *ScriptManager) ApplyTunnel(req *http.Request) (*http.Response, []string) {
	if m == nil {
		return nil, nil
	}
	var out scriptOutcome
	var hits []string
	for _, r := range m.List() {
		if !r.Enabled || !hasScriptHook(r.Source, "request") || !r.Match.matchesTunnel(req) {
			continue
		}
		clone := tunnelScriptRequest(req)
		st := &scriptState{
			m: m, script: r.Name, phase: "request", req: clone,
			allowBody: false, out: &out,
		}
		st.run(r)
		hits = append(hits, r.Name)
		if out.resp != nil {
			break
		}
	}
	return out.resp, hits
}

// ScriptGuide is the canonical description of the JS scripting API. The CLI
// guide, the control API and the GUI editor hint all read it, so the
// documented hooks cannot drift away from scriptState.object.
func ScriptGuide() string {
	return `Proxyware JS 规则引擎（沙箱，无网络 / 文件 / require）

脚本定义 onRequest(ctx) 与 / 或 onResponse(ctx)，按规则列表顺序执行：
  声明式规则 → JS 脚本 → 声明式 Mock → 网络工具 → 断点

ctx 只读字段：phase, method, host, path, url, scheme, headers, requestBody
响应阶段另有：status, respHeaders, responseBody, respHeader(name)

请求阶段方法：
  ctx.header(name) / ctx.setHeader(name, value) / ctx.delHeader(name)
  ctx.setMethod('POST') / ctx.setPath('/v2/users?limit=10')
  ctx.setRequestBody('{"a":1}')
响应阶段方法：
  ctx.respHeader(name) / ctx.setRespHeader(name, value) / ctx.delRespHeader(name)
  ctx.setStatus(418) / ctx.setResponseBody('{"ok":false}')
两个阶段通用：
  ctx.mock({status: 200, headers: {'X-Mock': '1'}, body: {ok: true}})
  ctx.log('message') 或 console.log / console.warn / console.error

示例：
function onRequest(ctx) {
  ctx.setHeader('X-Debug', 'proxyware');
  if (ctx.path.indexOf('/v1/') >= 0) {
    ctx.setPath(ctx.path.replace('/v1/', '/v2/'));
  }
  if (ctx.method === 'GET' && ctx.host.indexOf('example.com') >= 0) {
    ctx.mock({status: 200, body: JSON.stringify({mock: true})});
  }
}
function onResponse(ctx) {
  ctx.setRespHeader('X-Scripted', '1');
  console.log(ctx.method, ctx.path, ctx.status);
}

约束：脚本源码不超过 64KB，单钩子默认 100ms（timeout_ms 可调，上限 2000ms），
最多 32 条脚本；编译错误在安装时拒绝，运行错误写入脚本日志并放行原流量。
请求 / 响应体超过 16KB 捕获预览时不允许改写，避免静默截断。

声明式 Mock（-mocks 的 JSON 数组，最多 64 条）：
  {"id":"mock-1","name":"用户接口","enabled":true,
   "match":{"host":"api.example.com","path":"/users/*","method":"GET"},
   "status":200,"content_type":"application/json",
   "headers":{"X-Mock":"1"},"body":"{\"ok\":true,\"host\":\"{{host}}\"}",
   "template":true,"delay_ms":0}
  · body 或 file_path 至少填一个；file_path 指向的文件每次命中都会重新读取
  · template 为 true 时可在 body / content_type / 头值 / file_path 里用
    {{host}} {{path}} {{method}} {{url}} {{query.NAME}} {{header.NAME}}
    {{timestamp}} {{uuid}}
  · 也可用控制面 /api/mock_from_flow 从某条抓包会话直接生成
`
}

// responseScriptPreview is the shared read+rewrap used by the response phase
// so scripts and breakpoints never buffer a body twice. It returns the record
// preview, whether it was truncated, and a closer for the real upstream body.
func responseScriptPreview(resp *http.Response) ([]byte, bool, func()) {
	original := resp.Body
	prefix, trunc := readPreview(original, MaxBodyBytes)
	resp.Body = io.NopCloser(io.MultiReader(bytes.NewReader(prefix), original))
	return previewBytes(prefix, trunc, MaxBodyBytes), trunc, func() { _ = original.Close() }
}
