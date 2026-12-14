package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxyware/capture"
)

type capResult struct {
	OK         bool            `json:"ok"`
	Capability string          `json:"capability"`
	Result     json.RawMessage `json:"result"`
	Error      string          `json:"error"`
}

func TestControlScriptingAndMockCapabilities(t *testing.T) {
	c, srv := controlTestServer(t, "")
	var list struct {
		Capabilities []map[string]any `json:"capabilities"`
	}
	if code := controlGET(t, srv, "/api/capabilities", "", &list); code != 200 {
		t.Fatalf("capabilities = %d", code)
	}
	names := map[string]bool{}
	for _, item := range list.Capabilities {
		names[item["name"].(string)] = true
	}
	for _, want := range []string{
		"get_script_guide", "list_scripts", "get_script_status", "get_script_logs",
		"set_script", "set_scripts", "remove_script", "set_script_enabled",
		"list_mocks", "set_mock", "set_mocks", "remove_mock", "set_mock_enabled",
		"mock_from_flow", "build_postman", "export_postman",
	} {
		if !names[want] {
			t.Errorf("capability %q is missing", want)
		}
	}
	if len(c.caps) < 55 {
		t.Errorf("capability table shrank to %d", len(c.caps))
	}

	var set capResult
	script := map[string]any{
		"name": "api-script", "enabled": true,
		"match":  map[string]any{"path": "/scripted"},
		"source": "function onRequest(ctx) { ctx.setHeader('X-Controlled', '1'); ctx.log('installed'); }",
	}
	if code := controlPOST(t, srv, "/api/set_script", "", map[string]any{"script": script}, &set); code != 200 {
		t.Fatalf("set_script = %d %s", code, set.Error)
	}
	var installed capture.ScriptRule
	if err := json.Unmarshal(set.Result, &installed); err != nil || installed.ID == "" {
		t.Fatalf("set_script result = %s (%v)", set.Result, err)
	}
	var scriptsRes capResult
	var scripts struct {
		Count   int                  `json:"count"`
		Scripts []capture.ScriptRule `json:"scripts"`
	}
	if code := controlGET(t, srv, "/api/list_scripts", "", &scriptsRes); code != 200 {
		t.Fatalf("list_scripts = %d", code)
	}
	if err := json.Unmarshal(scriptsRes.Result, &scripts); err != nil ||
		scripts.Count != 1 || len(scripts.Scripts) != 1 {
		t.Errorf("list_scripts = %s", scriptsRes.Result)
	}
	var statusRes capResult
	if code := controlGET(t, srv, "/api/get_script_status", "", &statusRes); code != 200 {
		t.Errorf("get_script_status = %d", code)
	}
	var status capture.ScriptStats
	if err := json.Unmarshal(statusRes.Result, &status); err != nil {
		t.Errorf("get_script_status result = %s: %v", statusRes.Result, err)
	}
	var guideRes capResult
	var guide struct {
		Guide string `json:"guide"`
	}
	if code := controlGET(t, srv, "/api/get_script_guide", "", &guideRes); code != 200 {
		t.Fatalf("get_script_guide = %d", code)
	}
	if err := json.Unmarshal(guideRes.Result, &guide); err != nil || !strings.Contains(guide.Guide, "onRequest") {
		t.Errorf("get_script_guide result = %s", guideRes.Result)
	}
	// A syntax error must be refused by the API and leave the list alone.
	bad := map[string]any{"name": "bad", "source": "function onRequest(ctx) {"}
	var rejected capResult
	if code := controlPOST(t, srv, "/api/set_script", "", map[string]any{"script": bad}, &rejected); code == 200 {
		t.Error("set_script accepted a syntax error")
	}
	if len(c.proxy.Scripts.List()) != 1 {
		t.Error("rejected script changed the live list")
	}
	var toggle capResult
	if code := controlPOST(t, srv, "/api/set_script_enabled", "",
		map[string]any{"id": installed.ID, "enabled": false}, &toggle); code != 200 {
		t.Errorf("set_script_enabled = %d", code)
	}
	if c.proxy.Scripts.List()[0].Enabled {
		t.Error("script was not disabled through the API")
	}

	var mockRes capResult
	mock := map[string]any{
		"name": "api-mock", "enabled": true, "status": 202, "body": "mocked",
		"match": map[string]any{"path": "/api/*"},
	}
	if code := controlPOST(t, srv, "/api/set_mock", "", map[string]any{"mock": mock}, &mockRes); code != 200 {
		t.Fatalf("set_mock = %d %s", code, mockRes.Error)
	}
	var mocksRes capResult
	var mocks struct {
		Count int                `json:"count"`
		Mocks []capture.MockRule `json:"mocks"`
		Hits  uint64             `json:"hits"`
	}
	if code := controlGET(t, srv, "/api/list_mocks", "", &mocksRes); code != 200 {
		t.Fatalf("list_mocks = %d", code)
	}
	if err := json.Unmarshal(mocksRes.Result, &mocks); err != nil || mocks.Count != 1 {
		t.Errorf("list_mocks = %s", mocksRes.Result)
	}
	// The Postman capabilities must work on the real store snapshot.
	c.store.Add(&capture.Record{
		Method: "GET", Host: "api.example.com", Path: "/users/7", Scheme: "https",
		Status: "200", Reason: "OK", RespRaw: []byte(`{"ok":true}`),
	})
	var builtRes capResult
	var built struct {
		Collection capture.PostmanDoc     `json:"collection"`
		Summary    capture.PostmanSummary `json:"summary"`
	}
	if code := controlPOST(t, srv, "/api/build_postman", "", map[string]any{"max_examples": 1}, &builtRes); code != 200 {
		t.Fatalf("build_postman = %d", code)
	}
	if err := json.Unmarshal(builtRes.Result, &built); err != nil {
		t.Fatalf("build_postman result = %s: %v", builtRes.Result, err)
	}
	if built.Summary.Items != 1 || len(built.Collection.Item) != 1 ||
		built.Collection.Info.Schema != "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" {
		t.Errorf("build_postman result = %+v / %+v", built.Summary, built.Collection.Info)
	}
	path := filepath.Join(t.TempDir(), "collection.json")
	var exported capResult
	if code := controlPOST(t, srv, "/api/export_postman", "", map[string]any{"path": path}, &exported); code != 200 {
		t.Fatalf("export_postman = %d", code)
	}
	data, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(data), `"schema"`) {
		t.Errorf("exported collection missing: %v / %s", err, data)
	}
	var fromFlow capResult
	if code := controlPOST(t, srv, "/api/mock_from_flow", "",
		map[string]any{"id": 1, "name": "generated"}, &fromFlow); code != 200 {
		t.Fatalf("mock_from_flow = %d %s", code, fromFlow.Error)
	}
	if len(c.proxy.Mocks.List()) != 2 {
		t.Error("mock_from_flow did not install a rule")
	}
}
