package main

import (
	"os"
	"path/filepath"
	"testing"

	"proxyware/capture"
)

// A response-rewrite rule saved by the GUI must load through -rules and keep
// every response-side field; otherwise headless and GUI deployments diverge.
func TestRulesFileLoadsResponseRewrites(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "rules.json")
	doc := `[{"id":"r1","name":"响应重写","enabled":true,"kind":"rewrite",` +
		`"match":{"host":"api.example.com"},"set_resp_headers":{"X-Rewritten":"yes"},` +
		`"status_rewrite":203,"body_rewrite":"rewritten body"}]`
	if err := os.WriteFile(path, []byte(doc), 0600); err != nil {
		t.Fatal(err)
	}
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{RulesFile: path}); err != nil {
		t.Fatal(err)
	}
	rules := p.Rules.List()
	if len(rules) != 1 || rules[0].StatusRewrite != 203 ||
		rules[0].BodyRewrite != "rewritten body" ||
		rules[0].SetRespHeaders["X-Rewritten"] != "yes" {
		t.Fatalf("loaded rules = %+v", rules)
	}
	if err := rules[0].Validate(); err != nil {
		t.Errorf("loaded rule fails Validate: %v", err)
	}
}
