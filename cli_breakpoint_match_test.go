package main

import (
	"os"
	"path/filepath"
	"testing"

	"proxyware/capture"
)

// Headless deployments load breakpoints from -breakpoints and from config
// presets; both must preserve conditional-breakpoint fields.
func TestBreakpointConditionsLoadFromFilesAndConfig(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "breakpoints.json")
	doc := `[{"id":"bp-1","name":"条件断点","enabled":true,"phase":"response",` +
		`"path":"^/v\\d/","headers":{"X-Client":"^ios"},"body":"secret",` +
		`"regex":true,"negate":true}]`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{BreakpointsFile: path}); err != nil {
		t.Fatal(err)
	}
	rules := p.Breakpoints.List()
	if len(rules) != 1 {
		t.Fatalf("loaded breakpoints = %+v", rules)
	}
	r := rules[0]
	if !r.Regex || !r.Negate || r.Body != "secret" ||
		r.Headers["X-Client"] != "^ios" || r.Path != `^/v\d/` {
		t.Fatalf("conditions lost on load: %+v", r)
	}
	if err := r.Validate(); err != nil {
		t.Fatalf("loaded rule fails Validate: %v", err)
	}

	configPath := filepath.Join(dir, "preset.json")
	if err := p.ExportConfig(configPath); err != nil {
		t.Fatal(err)
	}
	q := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := q.ImportConfig(configPath); err != nil {
		t.Fatal(err)
	}
	got := q.Breakpoints.List()
	if len(got) != 1 || !got[0].Regex || got[0].Headers["X-Client"] != "^ios" ||
		!got[0].Negate {
		t.Errorf("config preset lost breakpoint conditions: %+v", got)
	}
}
