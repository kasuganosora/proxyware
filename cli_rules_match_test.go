package main

import (
	"os"
	"path/filepath"
	"testing"

	"proxyware/capture"
)

// Headless deployments load rules from -rules and from config presets; both
// paths must preserve the match conditions the GUI editor can save.
func TestRulesAndConfigPreserveMatchConditions(t *testing.T) {
	dir := t.TempDir()
	rulesPath := filepath.Join(dir, "rules.json")
	doc := `[{"id":"r1","name":"条件屏蔽","enabled":true,"kind":"block",` +
		`"match":{"path":"^/v\\d/","headers":{"X-Client":"^ios"},"body":"secret","regex":true,"negate":true},` +
		`"status":403}]`
	if err := os.WriteFile(rulesPath, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{RulesFile: rulesPath}); err != nil {
		t.Fatal(err)
	}
	rules := p.Rules.List()
	if len(rules) != 1 {
		t.Fatalf("loaded rules = %+v", rules)
	}
	m := rules[0].Match
	if !m.Regex || !m.Negate || m.Path != `^/v\d/` ||
		m.Headers["X-Client"] != "^ios" || m.Body != "secret" {
		t.Fatalf("conditions lost on load: %+v", m)
	}
	if err := rules[0].Validate(); err != nil {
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
	got := q.Rules.List()
	if len(got) != 1 || !got[0].Match.Regex ||
		got[0].Match.Headers["X-Client"] != "^ios" || got[0].Match.Negate != true {
		t.Errorf("config preset lost conditions: %+v", got)
	}
}
