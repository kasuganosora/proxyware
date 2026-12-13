package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sort"
	"strings"
	"testing"

	"proxyware/capture"
)

func controlTestServer(t *testing.T, token string) (*controlServer, *httptest.Server) {
	t.Helper()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = proxy.Stop() })
	c := newControlServer(proxy, store, token)
	srv := httptest.NewServer(c.Handler())
	t.Cleanup(srv.Close)
	return c, srv
}

func controlGET(t *testing.T, srv *httptest.Server, path, token string, dst any) int {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, srv.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if dst != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, dst); err != nil {
			t.Fatalf("bad JSON for %s: %v: %s", path, err, body)
		}
	}
	return resp.StatusCode
}

func controlPOST(t *testing.T, srv *httptest.Server, path, token string, args any, dst any) int {
	t.Helper()
	b, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, srv.URL+path, bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if dst != nil && resp.StatusCode == http.StatusOK {
		if err := json.Unmarshal(body, dst); err != nil {
			t.Fatalf("bad JSON for %s: %v: %s", path, err, body)
		}
	}
	return resp.StatusCode
}

// The whole point of the shared table: REST's capability list, MCP's
// tools/list and the dispatch map must be the same set of names.
func TestControlCapabilityTableIsSingleSourceForBothTransports(t *testing.T) {
	c, srv := controlTestServer(t, "")
	var rest struct {
		OK           bool             `json:"ok"`
		Capabilities []map[string]any `json:"capabilities"`
	}
	if code := controlGET(t, srv, "/api/capabilities", "", &rest); code != http.StatusOK || !rest.OK {
		t.Fatalf("capabilities endpoint = %d", code)
	}
	var restNames []string
	for _, item := range rest.Capabilities {
		name, _ := item["name"].(string)
		schema, _ := item["inputSchema"].(map[string]any)
		if typ, _ := schema["type"].(string); typ != "object" {
			t.Errorf("capability %s has a non-object inputSchema", name)
		}
		restNames = append(restNames, name)
	}

	m := newMCPServer(c, io.Discard)
	var mcpNames []string
	for _, tool := range m.tools() {
		if tool.InputSchema.Type != "object" {
			t.Errorf("MCP tool %s has a non-object inputSchema", tool.Name)
		}
		if got := tool.Annotations["readOnlyHint"]; got == c.byName[tool.Name].Mutates {
			t.Errorf("MCP tool %s readOnlyHint disagrees with Mutates", tool.Name)
		}
		mcpNames = append(mcpNames, tool.Name)
	}
	var tableNames []string
	for name := range c.byName {
		tableNames = append(tableNames, name)
	}
	sort.Strings(restNames)
	sort.Strings(mcpNames)
	sort.Strings(tableNames)
	if strings.Join(restNames, ",") != strings.Join(tableNames, ",") {
		t.Errorf("REST capabilities drifted from the dispatch table:\n%v\n%v", restNames, tableNames)
	}
	if strings.Join(mcpNames, ",") != strings.Join(tableNames, ",") {
		t.Errorf("MCP tools drifted from the dispatch table:\n%v\n%v", mcpNames, tableNames)
	}
	if len(tableNames) < 30 {
		t.Errorf("capability table unexpectedly small: %d", len(tableNames))
	}
}

func TestControlRESTGuardsAndStatusCounters(t *testing.T) {
	c, srv := controlTestServer(t, "")
	var status struct {
		Result map[string]any `json:"result"`
	}
	if code := controlGET(t, srv, "/api/status", "", &status); code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	for _, key := range []string{"capabilities", "calls", "writes", "errors", "rejected", "mcp", "auth"} {
		if status.Result[key] == nil {
			t.Fatalf("status lost its control-plane field %q: %+v", key, status.Result)
		}
	}
	// A mutating capability must refuse GET, and an undeclared argument must
	// be rejected by the schema instead of silently ignored.
	if code := controlGET(t, srv, "/api/clear_flows", "", nil); code != http.StatusMethodNotAllowed {
		t.Errorf("GET on a write capability = %d", code)
	}
	if code := controlPOST(t, srv, "/api/get_stats", "", map[string]any{"bogus": 1}, nil); code != http.StatusBadRequest {
		t.Errorf("unknown argument = %d", code)
	}
	if code := controlGET(t, srv, "/api/no_such_capability", "", nil); code != http.StatusNotFound {
		t.Errorf("unknown capability = %d", code)
	}
	// All three refusals happen before dispatch, so they must be visible in
	// rejected without inflating writes or the dispatch error counter.
	if c.rejected.Load() < 3 || c.writes.Load() != 0 || c.errors.Load() != 0 {
		t.Errorf("guard refusals are invisible: calls=%d writes=%d errors=%d rejected=%d",
			c.calls.Load(), c.writes.Load(), c.errors.Load(), c.rejected.Load())
	}
	var after struct {
		Result map[string]any `json:"result"`
	}
	if code := controlGET(t, srv, "/api/status", "", &after); code != http.StatusOK {
		t.Fatalf("status = %d", code)
	}
	if after.Result["rejected"].(float64) < 3 {
		t.Errorf("status did not expose rejects: %+v", after.Result)
	}
}

func TestControlRESTWriteReachesTheKernel(t *testing.T) {
	c, srv := controlTestServer(t, "")
	var out struct {
		Result map[string]any `json:"result"`
	}
	if code := controlPOST(t, srv, "/api/set_tools", "",
		map[string]any{"no_caching": true, "block_cookies": true}, &out); code != http.StatusOK {
		t.Fatalf("set_tools = %d", code)
	}
	if !c.proxy.NoCaching() || !c.proxy.BlockCookies() {
		t.Error("REST write did not reach the kernel tool state")
	}
	if code := controlPOST(t, srv, "/api/set_throttle", "",
		map[string]any{"latency_ms": 25, "bytes_per_second": 4096}, &out); code != http.StatusOK {
		t.Fatalf("set_throttle = %d", code)
	}
	if got := c.proxy.Throttle(); got.Latency.Milliseconds() != 25 || got.BytesPerSecond != 4096 {
		t.Errorf("throttle = %+v", got)
	}
	if code := controlPOST(t, srv, "/api/upsert_rule", "", map[string]any{
		"rule": map[string]any{"name": "from-api", "kind": "block", "match": map[string]any{"host": "example.com"}},
	}, &out); code != http.StatusOK {
		t.Fatalf("upsert_rule = %d", code)
	}
	if len(c.proxy.Rules.List()) != 1 || c.proxy.Rules.List()[0].Name != "from-api" {
		t.Errorf("rule did not reach the kernel: %+v", c.proxy.Rules.List())
	}
	// GET query arguments go through the same helpers as a JSON body.
	var list struct {
		Result struct {
			Count float64 `json:"count"`
		} `json:"result"`
	}
	if code := controlGET(t, srv, "/api/list_flows?query=host:example.com&limit=5", "", &list); code != http.StatusOK {
		t.Errorf("list_flows over GET query = %d", code)
	}
	if list.Result.Count != 0 {
		t.Errorf("empty store returned %v flows", list.Result.Count)
	}
}

func TestControlAPITokenAndLocalHostGuard(t *testing.T) {
	_, srv := controlTestServer(t, "local-secret")
	if code := controlGET(t, srv, "/api/status", "", nil); code != http.StatusUnauthorized {
		t.Errorf("missing token = %d", code)
	}
	if code := controlGET(t, srv, "/api/status", "wrong", nil); code != http.StatusUnauthorized {
		t.Errorf("wrong token = %d", code)
	}
	var status struct {
		Result map[string]any `json:"result"`
	}
	if code := controlGET(t, srv, "/api/status", "local-secret", &status); code != http.StatusOK {
		t.Errorf("valid token = %d", code)
	}
	if status.Result["auth"] != true {
		t.Error("status did not report that auth is on")
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/status", nil)
	req.Host = "attacker.example.com"
	req.Header.Set("Authorization", "Bearer local-secret")
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("external Host = %d, want 403", resp.StatusCode)
	}
	for _, addr := range []string{"0.0.0.0:9999", "198.51.100.7:9999", "not-an-address"} {
		if _, err := listenControl(newControlServer(nil, nil, ""), addr); err == nil {
			t.Errorf("listenControl accepted a non-loopback bind %q", addr)
		}
	}
}

// A real JSON-RPC conversation over pipes, including the notification rule,
// an unknown method and a failing tool call.
func TestMCPStdioProtocolConversation(t *testing.T) {
	c, _ := controlTestServer(t, "")
	var out bytes.Buffer
	in := strings.NewReader(strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"set_tools","arguments":{"no_caching":true}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_flow","arguments":{"id":999}}}`,
		`{"jsonrpc":"2.0","id":6,"method":"unknown/method"}`,
		`not json`,
	}, "\n") + "\n")
	if err := runMCP(c, in, &out); err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 7 {
		t.Fatalf("expected 7 responses (notification gets none), got %d:\n%s", len(lines), out.String())
	}
	responses := make(map[string]map[string]any)
	for _, line := range lines {
		var r map[string]any
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("stdout is not pure JSON-RPC: %q: %v", line, err)
		}
		if r["jsonrpc"] != "2.0" {
			t.Errorf("missing jsonrpc version: %+v", r)
		}
		id, _ := r["id"].(float64)
		responses[fmt.Sprint(int(id))] = r
	}
	init := responses["1"]
	result, _ := init["result"].(map[string]any)
	if result["protocolVersion"] != mcpProtocolVersion {
		t.Errorf("initialize = %+v", init)
	}
	list := responses["2"]
	tools, _ := list["result"].(map[string]any)["tools"].([]any)
	if len(tools) != len(c.caps) {
		t.Errorf("tools/list returned %d tools, want %d", len(tools), len(c.caps))
	}
	call := responses["4"]
	if call["result"].(map[string]any)["isError"] != false || !c.proxy.NoCaching() {
		t.Errorf("tools/call did not reach the kernel: %+v", call)
	}
	failed := responses["5"]
	if failed["result"].(map[string]any)["isError"] != true {
		t.Errorf("failed tool call was not reported with isError: %+v", failed)
	}
	if code := responses["6"]["error"].(map[string]any)["code"]; code != float64(-32601) {
		t.Errorf("unknown method error = %v", code)
	}
	if code := responses["0"]["error"].(map[string]any)["code"]; code != float64(-32700) {
		t.Errorf("parse error = %v", code)
	}
}

// Both transports must go through controlServer.call, not two dispatchers.
func TestMCPAndRESTShareOneDispatchPath(t *testing.T) {
	c, srv := controlTestServer(t, "")
	before := c.calls.Load()
	var out bytes.Buffer
	if err := runMCP(c, strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"set_tools","arguments":{"block_cookies":true}}}`+"\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !c.proxy.BlockCookies() {
		t.Error("MCP write did not reach the kernel")
	}
	if code := controlPOST(t, srv, "/api/set_tools", "", map[string]any{"block_cookies": false}, nil); code != http.StatusOK {
		t.Fatalf("REST write = %d", code)
	}
	if c.proxy.BlockCookies() {
		t.Error("REST write did not reach the same kernel state")
	}
	if got := c.calls.Load(); got != before+2 {
		t.Errorf("dispatch counters = %d, want %d", got, before+2)
	}
	if c.writes.Load() != 2 {
		t.Errorf("writes = %d, want 2", c.writes.Load())
	}
}

func TestControlCLIAndGUIWiringIsPresent(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"api-addr"`, `"api-token"`, `"mcp"`,
		"newControlServer(", "listenControl(", "runMCP(", "ctl.SetControlAPI("} {
		if !strings.Contains(string(src), want) {
			t.Errorf("CLI wiring missing %q", want)
		}
	}
	panelSrc, err := os.ReadFile("panel/window.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SetControlAPI", "控制 API：http://", "c.controlAPI"} {
		if !strings.Contains(string(panelSrc), want) {
			t.Errorf("GUI wiring missing %q", want)
		}
	}
}

// The status printer is the CLI's visibility surface for the control plane.
func TestControlPlaneAppearsInProxyStatus(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	cp := newControlServer(proxy, store, "")
	cp.mcpEnabled = true
	cp.calls.Add(3)
	cp.rejected.Add(1)
	controlPlane.Store(cp)
	defer controlPlane.Store(nil)

	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	printProxyStatus(proxy)
	_ = w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	_ = r.Close()
	out := string(data)
	for _, want := range []string{"控制 API：", "调用 3 次", "拒绝 1", "MCP 已启用"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}
}

// A "null" POST body decodes into a nil map; query arguments then write into
// it. That must not panic the control plane.
func TestControlPOSTNullBodyWithQueryDoesNotPanic(t *testing.T) {
	_, srv := controlTestServer(t, "")
	req, err := http.NewRequest(http.MethodPost, srv.URL+"/api/list_flows?limit=2",
		strings.NewReader("null"))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("bad response %q: %v", body, err)
	}
	if resp.StatusCode != http.StatusOK || out["ok"] != true {
		t.Fatalf("null body + query = %d %q", resp.StatusCode, body)
	}
}

// The control plane talks to an AI client, so upstream proxy credentials must
// never leave the process. The kernel must keep the real URL for dialing.
func TestControlPlaneRedactsUpstreamCredentials(t *testing.T) {
	c, srv := controlTestServer(t, "")
	const secret = "placeholder-secret"
	if err := c.proxy.SetUpstream(capture.UpstreamConfig{
		Enabled: true, URL: "socks5://agent:" + secret + "@198.51.100.7:1080",
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.proxy.Upstream().URL, secret) {
		t.Fatal("kernel lost the real credential")
	}
	var outputs []string
	for _, path := range []string{"/api/status", "/api/get_upstream", "/api/get_config"} {
		var out map[string]any
		if code := controlGET(t, srv, path, "", &out); code != http.StatusOK {
			t.Fatalf("%s = %d", path, code)
		}
		b, _ := json.Marshal(out)
		outputs = append(outputs, path+": "+string(b))
	}
	var mcpOut bytes.Buffer
	if err := runMCP(c, strings.NewReader(
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"status","arguments":{}}}`+"\n"), &mcpOut); err != nil {
		t.Fatal(err)
	}
	outputs = append(outputs, "mcp status: "+mcpOut.String())
	for _, out := range outputs {
		if strings.Contains(out, secret) || strings.Contains(out, "agent:"+secret) {
			t.Errorf("credential leaked through the control plane: %s", out)
		}
	}
	if !strings.Contains(outputs[1], "socks5://198.51.100.7:1080") {
		t.Errorf("redaction removed the useful host/port: %s", outputs[1])
	}
}

// Redaction is applied to every outbound status/config payload. A repeated
// application must not keep rewriting the marker or change the text.
func TestControlRedactionIsIdempotent(t *testing.T) {
	in := "socks5://agent:secret@198.51.100.7:1080 failed; http://u:p@other.example:80 too"
	once := redactControlText(in)
	twice := redactControlText(once)
	if once != twice || redactControlText(twice) != twice {
		t.Errorf("redaction is not idempotent: %q -> %q", once, twice)
	}
	if strings.Contains(once, "secret") || strings.Contains(once, "u:p") {
		t.Errorf("credentials survived: %q", once)
	}
}
