package capture

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A preset is the portable form of every setting that is not a captured
// session. Exporting and importing must restore all of them, not just rules.
func TestConfigRoundTripRestoresEverySetting(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	dir := t.TempDir()
	if err := p.Rules.SetPath(filepath.Join(dir, "rules.json")); err != nil {
		t.Fatal(err)
	}
	if err := p.Breakpoints.SetPath(filepath.Join(dir, "breakpoints.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rules.Upsert(Rule{
		ID: "rule-7", Name: "屏蔽", Enabled: true, Kind: RuleBlock,
		Match: RuleMatch{Host: "blocked.example.com"}, Status: 403, Body: "denied",
		SetRespHeaders: map[string]string{"X-Rewrite": "yes"},
		DelRespHeaders: []string{"ETag"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Breakpoints.Upsert(BreakpointRule{
		ID: "bp-9", Name: "请求断点", Enabled: true, Phase: BreakRequest, Host: "api.example.com",
	}); err != nil {
		t.Fatal(err)
	}
	p.SetMITMHosts([]string{"API.Example.com"}, []string{"bank.example.com"})
	if err := p.SetThrottle(Throttle{Latency: 40 * time.Millisecond, BytesPerSecond: 2048}); err != nil {
		t.Fatal(err)
	}
	p.SetTools(true, true)

	path := filepath.Join(dir, "nested", "preset.json")
	if err := p.ExportConfig(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0600 {
		t.Errorf("preset permissions = %o, want 0600", info.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc ProxyConfig
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("exported preset is not JSON: %v", err)
	}
	if doc.Version != ConfigVersion || len(doc.Rules) != 1 || len(doc.Breakpoints) != 1 {
		t.Fatalf("exported preset = %+v", doc)
	}
	if doc.Rules[0].SetRespHeaders["X-Rewrite"] != "yes" || len(doc.Rules[0].DelRespHeaders) != 1 {
		t.Fatalf("response rewrite fields lost on export: %+v", doc.Rules[0])
	}
	if !doc.NoCaching || !doc.BlockCookies || doc.Throttle.BytesPerSecond != 2048 {
		t.Fatalf("tools/throttle lost on export: %+v", doc)
	}

	// Wipe the live state, then import the preset into the same proxy.
	other, _ := newLoopbackProxy(t)
	if err := other.ImportConfig(path); err != nil {
		t.Fatal(err)
	}
	got := other.Config()
	if got.Version != ConfigVersion || len(got.Rules) != 1 || got.Rules[0].ID != "rule-7" ||
		got.Rules[0].SetRespHeaders["X-Rewrite"] != "yes" {
		t.Fatalf("rules after import = %+v", got.Rules)
	}
	if len(got.Breakpoints) != 1 || got.Breakpoints[0].ID != "bp-9" {
		t.Fatalf("breakpoints after import = %+v", got.Breakpoints)
	}
	allow, bypass := other.MITMHosts()
	if strings.Join(allow, ",") != "api.example.com" || strings.Join(bypass, ",") != "bank.example.com" {
		t.Fatalf("MITM scope after import = %v / %v", allow, bypass)
	}
	if other.Throttle().BytesPerSecond != 2048 || other.Throttle().Latency != 40*time.Millisecond {
		t.Fatalf("throttle after import = %+v", other.Throttle())
	}
	if !other.NoCaching() || !other.BlockCookies() {
		t.Fatalf("tools after import = %v", other.Tools())
	}
}

// ApplyConfig validates the entire document before touching live state. A
// single malformed rule must not leave a half-applied preset behind.
func TestApplyConfigRejectsBadDocumentsWithoutSideEffects(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	p.SetTools(true, false)
	if err := p.SetThrottle(Throttle{Latency: 10 * time.Millisecond}); err != nil {
		t.Fatal(err)
	}
	p.SetMITMHosts([]string{"keep.example.com"}, nil)

	bad := []ProxyConfig{
		{Version: ConfigVersion + 1, NoCaching: true},
		{Version: ConfigVersion, Throttle: Throttle{Latency: -time.Second}},
		{Version: ConfigVersion, Throttle: Throttle{BytesPerSecond: 1}},
		{Version: ConfigVersion, Rules: []Rule{{ID: "rule-1", Kind: "nonsense"}}, NoCaching: false},
		{Version: ConfigVersion, Breakpoints: []BreakpointRule{{ID: "bp-1", Phase: "nonsense"}}},
	}
	for i, cfg := range bad {
		if err := p.ApplyConfig(cfg); err == nil {
			t.Fatalf("case %d: invalid preset was accepted", i)
		}
	}
	if got := p.Config(); got.Version != ConfigVersion || len(got.Rules) != 0 ||
		len(got.Breakpoints) != 0 || got.Throttle.Latency != 10*time.Millisecond ||
		!got.NoCaching || got.BlockCookies {
		t.Fatalf("invalid preset changed live state: %+v", got)
	}
	allow, _ := p.MITMHosts()
	if strings.Join(allow, ",") != "keep.example.com" {
		t.Fatalf("invalid preset cleared MITM scope: %v", allow)
	}
}

// Imported IDs must advance nextID. Otherwise the next rule created from the
// GUI overwrites the first imported rule instead of appending a new one.
func TestApplyConfigRebuildsNextID(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	cfg := ProxyConfig{
		Version:     ConfigVersion,
		Rules:       []Rule{{ID: "rule-7", Name: "a", Kind: RuleBlock, Enabled: true}},
		Breakpoints: []BreakpointRule{{ID: "bp-9", Name: "b", Phase: BreakRequest, Enabled: true}},
	}
	if err := p.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	r, err := p.Rules.Upsert(Rule{Name: "new", Kind: RuleBlock, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "rule-8" {
		t.Errorf("new rule ID = %q, want rule-8", r.ID)
	}
	if len(p.Rules.List()) != 2 {
		t.Fatalf("imported rule was overwritten: %+v", p.Rules.List())
	}
	bp, err := p.Breakpoints.Upsert(BreakpointRule{Name: "new bp", Phase: BreakResponse, Enabled: true})
	if err != nil {
		t.Fatal(err)
	}
	if bp.ID != "bp-10" {
		t.Errorf("new breakpoint ID = %q, want bp-10", bp.ID)
	}
	if len(p.Breakpoints.List()) != 2 {
		t.Fatalf("imported breakpoint was overwritten: %+v", p.Breakpoints.List())
	}
}

// Config() must be detached: the GUI edits a JSON copy, and mutating that
// copy must never reach the proxy goroutines through a shared map/slice.
func TestConfigSnapshotIsDetached(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	if _, err := p.Rules.Upsert(Rule{
		ID: "rule-1", Kind: RuleRewrite, Enabled: true,
		SetHeaders: map[string]string{"X-A": "1"}, DelHeaders: []string{"X-B"},
	}); err != nil {
		t.Fatal(err)
	}
	p.SetMITMHosts([]string{"one.example.com"}, []string{"two.example.com"})
	cfg := p.Config()
	cfg.Rules[0].SetHeaders["X-A"] = "mutated"
	cfg.Rules[0].DelHeaders[0] = "mutated"
	cfg.MITMAllow[0] = "mutated.example.com"
	cfg.MITMBypass[0] = "mutated.example.com"
	cfg.Breakpoints = append(cfg.Breakpoints, BreakpointRule{ID: "bp-99", Phase: BreakBoth})

	live := p.Config()
	if live.Rules[0].SetHeaders["X-A"] != "1" || live.Rules[0].DelHeaders[0] != "X-B" {
		t.Fatalf("rule maps/slices are shared: %+v", live.Rules[0])
	}
	if live.MITMAllow[0] != "one.example.com" || live.MITMBypass[0] != "two.example.com" {
		t.Fatalf("MITM lists are shared: %v / %v", live.MITMAllow, live.MITMBypass)
	}
	if len(live.Breakpoints) != 0 {
		t.Fatalf("breakpoint slice is shared: %+v", live.Breakpoints)
	}
}

// Validation is up front, but RuleSet / BreakpointManager persist through
// separate files. If the second write fails, the first must be rolled back.
func TestApplyConfigRollsBackOnPersistenceFailure(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	dir := t.TempDir()
	if err := p.Rules.SetPath(filepath.Join(dir, "rules.json")); err != nil {
		t.Fatal(err)
	}
	if _, err := p.Rules.Upsert(Rule{ID: "rule-1", Name: "keep", Kind: RuleBlock, Enabled: true}); err != nil {
		t.Fatal(err)
	}
	bpPath := filepath.Join(dir, "breakpoints.json")
	if err := p.Breakpoints.SetPath(bpPath); err != nil {
		t.Fatal(err)
	}
	// Turn the breakpoint target into a directory so its saveLocked fails
	// while the rule write succeeds.
	if err := os.Mkdir(bpPath, 0755); err != nil {
		t.Fatal(err)
	}
	p.SetTools(true, false)
	p.SetMITMHosts([]string{"keep.example.com"}, nil)

	err := p.ApplyConfig(ProxyConfig{
		Version:     ConfigVersion,
		Rules:       []Rule{{ID: "rule-9", Name: "new", Kind: RuleBlock, Enabled: true}},
		Breakpoints: []BreakpointRule{{ID: "bp-9", Name: "new", Phase: BreakBoth, Enabled: true}},
		Throttle:    Throttle{Latency: time.Second},
		NoCaching:   false, BlockCookies: true,
	})
	if err == nil {
		t.Fatal("a failing breakpoint save was silently ignored")
	}
	got := p.Config()
	if len(got.Rules) != 1 || got.Rules[0].ID != "rule-1" {
		t.Fatalf("rules were left half-applied: %+v", got.Rules)
	}
	if len(got.Breakpoints) != 0 {
		t.Fatalf("breakpoints were left half-applied: %+v", got.Breakpoints)
	}
	if got.Throttle.Latency != 0 || got.BlockCookies || !got.NoCaching {
		t.Fatalf("throttle/tools were left half-applied: %+v", got)
	}
	allow, _ := p.MITMHosts()
	if strings.Join(allow, ",") != "keep.example.com" {
		t.Fatalf("MITM scope was left half-applied: %v", allow)
	}
	// The rule file on disk must agree with the in-memory rollback.
	data, err := os.ReadFile(filepath.Join(dir, "rules.json"))
	if err != nil {
		t.Fatal(err)
	}
	var onDisk []Rule
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatal(err)
	}
	if len(onDisk) != 1 || onDisk[0].ID != "rule-1" {
		t.Fatalf("rule file contains half-applied preset: %+v", onDisk)
	}
}

// A hand-written preset spells the latency in milliseconds. The real CLI
// smoke caught that the default time.Duration encoding used "Latency" with
// nanoseconds, so "latency_ms": 10 was silently ignored on import.
func TestThrottleJSONUsesReadableMilliseconds(t *testing.T) {
	doc := ProxyConfig{Version: ConfigVersion, Throttle: Throttle{
		Latency: 125 * time.Millisecond, BytesPerSecond: 40 * 1024,
	}}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"latency_ms":125`) ||
		!strings.Contains(string(data), `"bytes_per_second":40960`) ||
		strings.Contains(string(data), `"Latency"`) {
		t.Fatalf("throttle JSON is not human-readable: %s", data)
	}
	var back ProxyConfig
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	if back.Throttle != doc.Throttle {
		t.Fatalf("throttle round-trip = %+v, want %+v", back.Throttle, doc.Throttle)
	}
	// Presets exported before the fix (Go field names, ns latency) still load.
	var legacy ProxyConfig
	if err := json.Unmarshal([]byte(`{"version":1,"throttle":{"Latency":10000000,"BytesPerSecond":2048}}`), &legacy); err != nil {
		t.Fatal(err)
	}
	if legacy.Throttle.Latency != 10*time.Millisecond || legacy.Throttle.BytesPerSecond != 2048 {
		t.Fatalf("legacy throttle = %+v", legacy.Throttle)
	}
	// Typos must be loud, not silently dropped.
	if err := json.Unmarshal([]byte(`{"version":1,"throttle":{"latency":10}}`), &legacy); err == nil {
		t.Fatal("an unknown throttle field was silently ignored")
	}
}

func TestImportConfigReportsMissingAndMalformedFiles(t *testing.T) {
	p, _ := newLoopbackProxy(t)
	if err := p.ImportConfig(filepath.Join(t.TempDir(), "missing.json")); err == nil {
		t.Fatal("missing preset file was silently ignored")
	}
	bad := filepath.Join(t.TempDir(), "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.ImportConfig(bad); err == nil {
		t.Fatal("malformed preset JSON was accepted")
	}
}
