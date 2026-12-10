package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The external proxy chain must travel with the portable configuration set,
// just like rules and filter presets do.
func TestConfigRoundTripsUpstream(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	want := UpstreamConfig{
		Enabled: true,
		URL:     "socks5://user:secret@10.0.0.5:1080",
		Bypass:  []string{"*.internal", "localhost"},
	}
	if err := p.SetUpstream(want); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "nested", "config.json")
	if err := p.ExportConfig(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	data := string(raw)
	if !strings.Contains(data, `"url": "socks5://user:secret@10.0.0.5:1080"`) {
		t.Fatalf("export omitted the upstream URL: %s", data)
	}
	var doc ProxyConfig
	if err := json.Unmarshal([]byte(data), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Upstream == nil || doc.Upstream.URL != want.URL || len(doc.Upstream.Bypass) != 2 {
		t.Fatalf("config snapshot upstream = %+v", doc.Upstream)
	}
	back := NewProxy("127.0.0.1:0", NewStore())
	if err := back.ImportConfig(path); err != nil {
		t.Fatal(err)
	}
	got := back.Upstream()
	if !got.Enabled || got.ShortURL() != "socks5://10.0.0.5:1080" ||
		strings.Join(got.Bypass, ",") != "*.internal,localhost" {
		t.Errorf("upstream lost on import: %+v", got)
	}
	// A preset without the field must not clear a chain applied by -upstream.
	if err := back.ApplyConfig(ProxyConfig{Version: ConfigVersion}); err != nil {
		t.Fatal(err)
	}
	if !back.Upstream().Enabled {
		t.Error("unversioned upstream field cleared a live CLI chain")
	}
}

func TestApplyConfigRejectsBadUpstreamWithoutRollback(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	good := UpstreamConfig{Enabled: true, URL: "http://10.0.0.9:8080"}
	if err := p.SetUpstream(good); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rules.Upsert(Rule{ID: "keep", Name: "keep", Kind: RuleBlock, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	// A self-referencing chain passes Validate() but fails SetUpstream(), so
	// this exercises the applyConfigValidated rollback path.
	bad := ProxyConfig{
		Version: ConfigVersion,
		Rules:   []Rule{{ID: "new", Name: "new", Kind: RuleBlock, Enabled: true}},
		Upstream: &UpstreamConfig{Enabled: true,
			URL: "http://" + p.ListenAddr()},
	}
	if err := p.ApplyConfig(bad); err == nil {
		t.Fatal("self-referencing upstream was accepted by the config set")
	}
	if got := p.Upstream(); got.URL != good.URL {
		t.Errorf("failed apply left the chain as %+v", got)
	}
	if rules := p.Rules.List(); len(rules) != 1 || rules[0].ID != "keep" {
		t.Errorf("failed apply did not roll back the rules: %+v", rules)
	}
	// The validation-only path rejects a bad scheme before touching anything.
	if err := p.ApplyConfig(ProxyConfig{Version: ConfigVersion,
		Upstream: &UpstreamConfig{Enabled: true, URL: "ftp://host:21"}}); err == nil {
		t.Error("invalid upstream scheme was accepted")
	}
}
