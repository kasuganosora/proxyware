package main

import (
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"proxyware/capture"
)

// controlCapability is the single source of truth for both the local HTTP
// control API and the MCP stdio server. REST routes, MCP tools/list and
// tools/call are all generated from the same table, so the two transports
// cannot drift apart. Every Call reaches an existing kernel method; this
// layer owns no traffic state of its own.
type controlCapability struct {
	Name        string
	Description string
	Mutates     bool
	Schema      controlSchema
	Call        func(*controlServer, map[string]json.RawMessage) (any, error)
}

type controlSchema struct {
	Type       string                     `json:"type"`
	Properties map[string]controlProperty `json:"properties"`
	Required   []string                   `json:"required,omitempty"`
}

type controlProperty struct {
	Type        string `json:"type"`
	Description string `json:"description"`
}

type controlServer struct {
	proxy  *capture.Proxy
	store  *capture.Store
	token  string
	caps   []controlCapability
	byName map[string]controlCapability

	calls    atomic.Uint64
	writes   atomic.Uint64
	errors   atomic.Uint64
	rejected atomic.Uint64 // requests refused before dispatch (auth, Host, method, shape)
	started  time.Time
	// mcpEnabled is reported by the status capability. The stdio transport
	// is process-wide, so it is a startup property rather than per-request.
	mcpEnabled bool
}

func newControlServer(p *capture.Proxy, s *capture.Store, token string) *controlServer {
	srv := &controlServer{
		proxy: p, store: s, token: strings.TrimSpace(token), started: time.Now(),
	}
	srv.caps = controlCapabilities()
	srv.byName = make(map[string]controlCapability, len(srv.caps))
	for _, c := range srv.caps {
		if _, dup := srv.byName[c.Name]; dup {
			panic("duplicate control capability " + c.Name)
		}
		srv.byName[c.Name] = c
	}
	return srv
}

// call is the only dispatch point: it validates the argument names against
// the declared schema, applies the shared counters and wraps every error.
func (s *controlServer) call(name string, args map[string]json.RawMessage) (any, error) {
	c, ok := s.byName[name]
	if !ok {
		return nil, fmt.Errorf("未知能力 %q", name)
	}
	for k := range args {
		if _, ok := c.Schema.Properties[k]; !ok {
			return nil, fmt.Errorf("能力 %s 不支持参数 %q", name, k)
		}
	}
	for _, k := range c.Schema.Required {
		if _, ok := args[k]; !ok {
			return nil, fmt.Errorf("能力 %s 缺少参数 %q", name, k)
		}
	}
	s.calls.Add(1)
	if c.Mutates {
		s.writes.Add(1)
	}
	out, err := c.Call(s, args)
	if err != nil {
		s.errors.Add(1)
		return nil, err
	}
	return out, nil
}

func (s *controlServer) capabilityList() []map[string]any {
	out := make([]map[string]any, 0, len(s.caps))
	for _, c := range s.caps {
		out = append(out, map[string]any{
			"name": c.Name, "description": c.Description,
			"mutates": c.Mutates, "inputSchema": c.Schema,
		})
	}
	return out
}

// The control plane may be driven by an AI agent, so anything it returns is
// redacted before it leaves the process. Only upstream proxy credentials are
// removed: captured traffic itself is what a debugging proxy exists to show.
var controlUserinfo = regexp.MustCompile(`://[^/@\s]*@`)

func redactControlText(s string) string {
	return controlUserinfo.ReplaceAllString(s, "://***@")
}

func redactedUpstream(c capture.UpstreamConfig) capture.UpstreamConfig {
	out := c
	out.URL = redactControlText(c.URL)
	if u, err := url.Parse(strings.TrimSpace(c.URL)); err == nil && u.Host != "" {
		out.URL = u.Scheme + "://" + u.Host
	}
	out.Bypass = append([]string(nil), c.Bypass...)
	return out
}

func redactedStatus(s capture.ProxyStatus) capture.ProxyStatus {
	out := s
	out.Upstream = redactedUpstream(s.Upstream)
	out.UpstreamError = redactControlText(s.UpstreamError)
	out.ServeError = redactControlText(s.ServeError)
	return out
}

func redactedConfig(c capture.ProxyConfig) capture.ProxyConfig {
	out := c
	if c.Upstream != nil {
		u := redactedUpstream(*c.Upstream)
		out.Upstream = &u
	}
	return out
}

func (s *controlServer) apiStatus() map[string]any {
	return map[string]any{
		"running":      s.proxy.Running(),
		"listen":       s.proxy.ListenAddr(),
		"status":       redactedStatus(s.proxy.Status()),
		"redaction":    "upstream-credentials-only",
		"capabilities": len(s.caps),
		"calls":        s.calls.Load(),
		"writes":       s.writes.Load(),
		"errors":       s.errors.Load(),
		"rejected":     s.rejected.Load(),
		"mcp":          s.mcpEnabled,
		"auth":         s.token != "",
		"uptime_ms":    time.Since(s.started).Milliseconds(),
	}
}

// isControlAPIHost is stricter than the onboarding page's local-Host guard:
// the control plane never binds a LAN address, so only loopback literals and
// localhost are accepted. This closes the DNS-rebinding path even when the
// listener itself is loopback-only.
func isControlAPIHost(host string) bool {
	h := strings.TrimSpace(host)
	if h == "" {
		return false
	}
	if i := strings.LastIndex(h, ":"); i > 0 && !strings.HasPrefix(h, "[") {
		h = h[:i]
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	return net.ParseIP(h) != nil && (net.ParseIP(h).IsLoopback() || net.ParseIP(h).IsUnspecified())
}

func (s *controlServer) authorized(r *http.Request) bool {
	if s.token == "" {
		return true
	}
	got := ""
	if v := r.Header.Get("Authorization"); strings.HasPrefix(v, "Bearer ") {
		got = strings.TrimPrefix(v, "Bearer ")
	} else if v := r.Header.Get("X-Proxyware-Token"); v != "" {
		got = v
	}
	return subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) == 1
}

func (s *controlServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/capabilities", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			controlReject(s, w, http.StatusMethodNotAllowed, "只读能力清单请用 GET")
			return
		}
		controlWriteJSON(w, http.StatusOK, map[string]any{
			"ok": true, "capabilities": s.capabilityList(),
		})
	})
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.Trim(strings.TrimPrefix(r.URL.Path, "/api/"), "/")
		c, ok := s.byName[name]
		if !ok || name == "" || strings.Contains(name, "/") {
			controlReject(s, w, http.StatusNotFound, "未知能力 "+name)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodPost {
			controlReject(s, w, http.StatusMethodNotAllowed, "控制 API 仅支持 GET / POST")
			return
		}
		if c.Mutates && r.Method != http.MethodPost {
			controlReject(s, w, http.StatusMethodNotAllowed, "写能力 "+name+" 需要 POST")
			return
		}
		args, err := controlArgs(r)
		if err != nil {
			controlReject(s, w, http.StatusBadRequest, err.Error())
			return
		}
		out, err := s.call(name, args)
		if err != nil {
			controlReject(s, w, http.StatusBadRequest, err.Error())
			return
		}
		controlWriteJSON(w, http.StatusOK, map[string]any{
			"ok": true, "capability": name, "result": out,
		})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !isControlAPIHost(r.Host) {
			controlReject(s, w, http.StatusForbidden, "控制 API 只接受本机 Host")
			return
		}
		if !s.authorized(r) {
			controlReject(s, w, http.StatusUnauthorized, "控制 API 凭据无效")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func controlArgs(r *http.Request) (map[string]json.RawMessage, error) {
	args := map[string]json.RawMessage{}
	if r.Method == http.MethodPost && r.ContentLength != 0 {
		if err := json.NewDecoder(r.Body).Decode(&args); err != nil {
			return nil, fmt.Errorf("请求体不是 JSON 对象: %w", err)
		}
		// A literal "null" body decodes into a nil map; query arguments
		// below would then panic on assignment.
		if args == nil {
			args = map[string]json.RawMessage{}
		}
	}
	// Query values are strings; encode them as JSON strings so the same
	// argument helpers serve GET and POST. Explicit POST fields win.
	for k, vs := range r.URL.Query() {
		if len(vs) == 0 {
			continue
		}
		if _, exists := args[k]; exists {
			continue
		}
		b, err := json.Marshal(vs[len(vs)-1])
		if err != nil {
			return nil, err
		}
		args[k] = b
	}
	return args, nil
}

func controlWriteJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// controlReject counts every request refused before dispatch. Without this
// the status capability would only show successful calls and a client that
// is repeatedly rejected (bad token, wrong Host, wrong method) would be
// invisible in the control plane's own telemetry.
func controlReject(s *controlServer, w http.ResponseWriter, code int, msg string) {
	s.rejected.Add(1)
	controlWriteJSON(w, code, map[string]any{"ok": false, "error": msg})
}

// isLoopbackBindHost is deliberately stricter than isControlAPIHost: a bind
// to 0.0.0.0 or [::] would expose the mutation surface on every interface,
// whereas an unspecified Host header on a loopback listener is harmless.
func isLoopbackBindHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// listenControl starts the control plane on its own listener. It refuses a
// non-loopback bind explicitly: exposing an unauthenticated mutation surface
// on a LAN interface must never happen by accident.
func listenControl(s *controlServer, addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, fmt.Errorf("控制 API 地址无效: %w", err)
	}
	if !isLoopbackBindHost(host) {
		return nil, fmt.Errorf("控制 API 只能监听本机回环地址，收到 %q", host)
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("控制 API 监听失败: %w", err)
	}
	return ln, nil
}

func argString(args map[string]json.RawMessage, key string) (string, error) {
	raw, ok := args[key]
	if !ok {
		return "", nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return "", fmt.Errorf("参数 %s 必须是字符串", key)
	}
	return v, nil
}

func argInt(args map[string]json.RawMessage, key string) (int, error) {
	raw, ok := args[key]
	if !ok {
		return 0, nil
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n, nil
	}
	var v string
	if err := json.Unmarshal(raw, &v); err != nil {
		return 0, fmt.Errorf("参数 %s 必须是整数", key)
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, fmt.Errorf("参数 %s 必须是整数", key)
	}
	return n, nil
}

func argBool(args map[string]json.RawMessage, key string, fallback bool) (bool, error) {
	raw, ok := args[key]
	if !ok {
		return fallback, nil
	}
	var v bool
	if err := json.Unmarshal(raw, &v); err == nil {
		return v, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return false, fmt.Errorf("参数 %s 必须是布尔值", key)
	}
	v, err := strconv.ParseBool(s)
	if err != nil {
		return false, fmt.Errorf("参数 %s 必须是布尔值", key)
	}
	return v, nil
}

func argStrings(args map[string]json.RawMessage, key string) ([]string, error) {
	raw, ok := args[key]
	if !ok {
		return nil, nil
	}
	var v []string
	if err := json.Unmarshal(raw, &v); err == nil {
		return v, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("参数 %s 必须是字符串数组", key)
	}
	for _, part := range strings.Split(one, ",") {
		if p := strings.TrimSpace(part); p != "" {
			v = append(v, p)
		}
	}
	return v, nil
}

func argIDs(args map[string]json.RawMessage, key string) ([]int, error) {
	raw, ok := args[key]
	if !ok {
		return nil, nil
	}
	var v []int
	if err := json.Unmarshal(raw, &v); err == nil {
		return v, nil
	}
	var one string
	if err := json.Unmarshal(raw, &one); err != nil {
		return nil, fmt.Errorf("参数 %s 必须是整数数组", key)
	}
	for _, part := range strings.Split(one, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil {
			return nil, fmt.Errorf("参数 %s 必须是整数数组", key)
		}
		v = append(v, n)
	}
	return v, nil
}

// argObject decodes an argument into one of the kernel's existing config
// structs. Reusing those types keeps the control plane's JSON shape identical
// to the config set format instead of inventing a second schema.
func argObject[T any](args map[string]json.RawMessage, key string) (T, error) {
	var out T
	raw, ok := args[key]
	if !ok {
		return out, nil
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return out, fmt.Errorf("参数 %s 格式无效: %w", key, err)
	}
	return out, nil
}

// postmanOptionsFromArgs is the shared argument shape of build_postman and
// export_postman, so the two transports cannot disagree about document
// options (and the MCP tool schema stays honest about accepted fields).
func postmanOptionsFromArgs(args map[string]json.RawMessage) (capture.PostmanOptions, error) {
	var opts capture.PostmanOptions
	var err error
	if opts.Name, err = argString(args, "name"); err != nil {
		return opts, err
	}
	if opts.Host, err = argString(args, "host"); err != nil {
		return opts, err
	}
	if opts.IDs, err = argIDs(args, "ids"); err != nil {
		return opts, err
	}
	if opts.IncludeStatic, err = argBool(args, "include_static", false); err != nil {
		return opts, err
	}
	if opts.RawPaths, err = argBool(args, "raw_paths", false); err != nil {
		return opts, err
	}
	if opts.MaxExamples, err = argInt(args, "max_examples"); err != nil {
		return opts, err
	}
	return opts, nil
}

func mustRecord(s *controlServer, args map[string]json.RawMessage) (capture.Record, error) {
	id, err := argInt(args, "id")
	if err != nil {
		return capture.Record{}, err
	}
	r, ok := s.store.Get(id)
	if !ok {
		return capture.Record{}, fmt.Errorf("会话 #%d 不存在", id)
	}
	return r, nil
}
