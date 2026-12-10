package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFilterPresetsRoundTripThroughConfig(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	presets := []FilterPreset{
		{Name: "错误请求", Query: "status:4 flag:error"},
		{Name: "JSON API", Query: "type:json host:api"},
	}
	if err := p.SetFilterPresets(presets); err != nil {
		t.Fatal(err)
	}
	// The setter must own its slice: editing the caller's copy later cannot
	// silently rewrite live configuration.
	presets[0].Query = "mutated"
	if got := p.FilterPresets(); got[0].Query != "status:4 flag:error" {
		t.Fatalf("setter kept the caller's slice: %+v", got)
	}
	if q, ok := p.FilterPreset("json api"); !ok || q != "type:json host:api" {
		t.Errorf("lookup by name = %q / %v", q, ok)
	}
	if _, ok := p.FilterPreset("missing"); ok {
		t.Error("unknown preset resolved")
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "preset.json")
	if err := p.ExportConfig(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"filters"`) ||
		!strings.Contains(string(raw), `"status:4 flag:error"`) {
		t.Fatalf("config export omitted presets: %s", string(raw))
	}
	q := NewProxy("127.0.0.1:0", NewStore())
	if err := q.ImportConfig(path); err != nil {
		t.Fatal(err)
	}
	got := q.FilterPresets()
	if len(got) != 2 || got[0].Name != "错误请求" || got[1].Query != "type:json host:api" {
		t.Errorf("config round-trip = %+v", got)
	}
	if cfg := q.Config(); len(cfg.Filters) != 2 {
		t.Errorf("Config() omitted presets: %+v", cfg)
	}
}

func TestApplyConfigRejectsBadFilterPresetsAtomically(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.SetFilterPresets([]FilterPreset{{Name: "keep", Query: "status:4"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rules.Upsert(Rule{Name: "original", Enabled: true, Kind: RuleBlock}); err != nil {
		t.Fatal(err)
	}
	tooMany := make([]FilterPreset, maxFilterPresets+1)
	for i := range tooMany {
		tooMany[i] = FilterPreset{Name: "p" + string(rune('a'+i%26)) + string(rune('0'+i/26)), Query: "status:4"}
	}
	bad := []ProxyConfig{
		{Version: ConfigVersion, Filters: []FilterPreset{{Name: "", Query: "x"}}},
		{Version: ConfigVersion, Filters: []FilterPreset{{Name: "a", Query: ""}}},
		{Version: ConfigVersion, Filters: []FilterPreset{{Name: "a", Query: "x"}, {Name: "a", Query: "y"}}},
		{Version: ConfigVersion, Filters: tooMany},
	}
	for _, cfg := range bad {
		cfg.Rules = []Rule{{Name: "replacement", Enabled: true, Kind: RuleBlock}}
		if err := p.ApplyConfig(cfg); err == nil {
			t.Errorf("invalid presets accepted: %+v", cfg.Filters)
		}
		if got := p.FilterPresets(); len(got) != 1 || got[0].Name != "keep" {
			t.Errorf("presets changed on a rejected config: %+v", got)
		}
		if got := p.Rules.List(); len(got) != 1 || got[0].Name != "original" {
			t.Errorf("rules changed on a rejected config: %+v", got)
		}
	}
}
