package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxyware/capture"
)

// The new CLI surfaces are declared in main() (which cannot be invoked from
// a test), so their wiring is checked statically like the other flags; the
// behaviour they wire up is exercised through configureProxy and runCheck.
func TestScriptingMockAndPostmanCLIWiring(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, decl := range []string{
		`flag.String("scripts"`, `flag.String("mocks"`, `flag.Bool("script-guide"`,
		`flag.String("postman"`, `flag.String("postman-host"`,
		`flag.Bool("postman-raw-paths"`, `flag.Bool("postman-static"`,
		`flag.Int("postman-examples"`,
	} {
		if !strings.Contains(text, decl) {
			t.Errorf("missing CLI declaration %s", decl)
		}
	}
	for _, want := range []string{
		"ScriptsFile:      *scriptsFile", "MocksFile:        *mocksFile",
		"p.Scripts.SetPath(o.ScriptsFile)", "p.Mocks.SetPath(o.MocksFile)",
		"capture.ScriptGuide()", "store.ExportPostman(opts.Postman, capture.PostmanOptions{",
		"PostmanRawPaths: *postmanRaw",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer wires %q", want)
		}
	}
}

func TestConfigureProxyLoadsScriptAndMockFiles(t *testing.T) {
	dir := t.TempDir()
	scripts := filepath.Join(dir, "scripts.json")
	mocks := filepath.Join(dir, "mocks.json")
	scriptDoc := []capture.ScriptRule{{
		Name: "from-file", Enabled: true,
		Source: "function onRequest(ctx) { ctx.setHeader('X-From-File', '1'); }",
	}}
	mockDoc := []capture.MockRule{{
		Name: "from-file", Enabled: true, Status: 200, Body: "ok",
		Match: capture.RuleMatch{Path: "/m"},
	}}
	for path, doc := range map[string]any{scripts: scriptDoc, mocks: mockDoc} {
		data, err := json.Marshal(doc)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0644); err != nil {
			t.Fatal(err)
		}
	}
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{ScriptsFile: scripts, MocksFile: mocks}); err != nil {
		t.Fatalf("configureProxy: %v", err)
	}
	if len(p.Scripts.List()) != 1 || len(p.Mocks.List()) != 1 {
		t.Fatal("script/mock files were not installed")
	}
	if _, err := p.Scripts.Upsert(capture.ScriptRule{
		Name: "added", Source: "function onResponse(ctx){}",
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.ReadFile(scripts); err != nil {
		t.Fatal(err)
	}
	var persisted []capture.ScriptRule
	data, _ := os.ReadFile(scripts)
	if err := json.Unmarshal(data, &persisted); err != nil || len(persisted) != 2 {
		t.Errorf("script file not persisted: %v / %s", err, data)
	}
	// Malformed JS must be rejected before a file is loaded.
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`[{"name":"bad","source":"function onRequest(ctx) {"}]`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := configureProxy(p, proxyOptions{ScriptsFile: bad}); err == nil {
		t.Error("configureProxy accepted a script with a syntax error")
	}
	if len(p.Scripts.List()) != 2 {
		t.Error("a failed script load mutated the live list")
	}
}

func TestRunCheckExportsPostmanCollection(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "api.postman_collection.json")
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if code := runCheck(store, proxy, replayOptions{Postman: path, PostmanExamples: 1}); code != 0 {
		t.Fatalf("runCheck = %d", code)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc capture.PostmanDoc
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("exported document is not a Postman collection: %v", err)
	}
	if doc.Info.Schema != "https://schema.getpostman.com/json/collection/v2.1.0/collection.json" ||
		len(doc.Item) == 0 {
		t.Errorf("empty or wrong collection: %+v", doc.Info)
	}
}

func TestScriptGuideDocumentsTheSandbox(t *testing.T) {
	guide := capture.ScriptGuide()
	for _, want := range []string{"onRequest", "onResponse", "ctx.mock", "setRespHeader",
		"console.log", "timeout_ms", "沙箱"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide is missing %q", want)
		}
	}
}
