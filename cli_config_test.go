package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyware/capture"
)

// -import-config/-export-config are declared inside main(), so the guard is
// static like the other CLI flag tests. It also fixes the ordering: importing
// before configureProxy lets an explicit -rules / -throttle flag win.
func TestConfigFlagsAreDeclaredAndOrdered(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"import-config", "export-config"} {
		if !strings.Contains(text, `flag.String("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"proxy.ImportConfig(*importConfig)", "proxy.ExportConfig(*exportConfig)",
		"flag.Visit(", "throttlePresetExplicit", "ThrottlePreset:   throttlePresetValue",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
	proxyInit := strings.Index(text, "proxy := capture.NewProxy(")
	importAt := strings.Index(text, "proxy.ImportConfig(*importConfig)")
	configureAt := strings.Index(text, "configureProxy(proxy, proxyOptions{")
	if proxyInit < 0 || importAt < 0 || configureAt < 0 || !(proxyInit < importAt && importAt < configureAt) {
		t.Fatalf("preset import must run after proxy creation but before explicit flags: %d %d %d",
			proxyInit, importAt, configureAt)
	}
}

// configureProxy must not reset a preset's throttle when -throttle was left
// at its default. An explicit -throttle still wins, which is the documented
// precedence for scripted overrides.
func TestConfigureProxyKeepsImportedThrottleUnlessExplicit(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := p.SetThrottle(capture.Throttle{Latency: 25 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	if err := configureProxy(p, proxyOptions{ThrottlePreset: ""}); err != nil {
		t.Fatal(err)
	}
	if got := p.Throttle().Latency; got != 25*time.Millisecond {
		t.Fatalf("default flag wiped the imported throttle: %v", got)
	}
	if err := configureProxy(p, proxyOptions{ThrottlePreset: "off"}); err != nil {
		t.Fatal(err)
	}
	if p.Throttle().Enabled() {
		t.Fatal("explicit -throttle off did not override the preset")
	}
}

// The CLI preset must be a real import, not a second hand-written config
// parser: -import-config and the GUI file button consume the same document.
func TestImportConfigFlagMatchesGUIFileFormat(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "preset.json")
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := p.ApplyConfig(capture.ProxyConfig{
		Version: capture.ConfigVersion,
		Rules:   []capture.Rule{{ID: "rule-5", Name: "cli", Kind: capture.RuleBlock, Enabled: true}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := p.ExportConfig(path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc capture.ProxyConfig
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != capture.ConfigVersion || len(doc.Rules) != 1 || doc.Rules[0].ID != "rule-5" {
		t.Fatalf("preset file has an unexpected shape: %+v", doc)
	}
	q := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := q.ImportConfig(path); err != nil {
		t.Fatal(err)
	}
	got := q.Config()
	if len(got.Rules) != 1 || got.Rules[0].ID != "rule-5" {
		t.Fatalf("CLI preset did not restore rules: %+v", got.Rules)
	}
}
