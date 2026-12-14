package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// ConfigVersion is bumped when a field changes meaning. An unversioned (0)
// file is accepted as v1 so hand-written presets stay usable.
const ConfigVersion = 1

// FilterPreset is a named structured query saved with a configuration
// preset. Proxyman/Charles expose these as reusable filter sets; keeping them
// on the Proxy (not in the Store) makes them part of the portable setup.
type FilterPreset struct {
	Name  string `json:"name"`
	Query string `json:"query"`
}

const maxFilterPresets = 32

func validateFilterPresets(items []FilterPreset) error {
	if len(items) > maxFilterPresets {
		return fmt.Errorf("筛选预设过多（%d > %d）", len(items), maxFilterPresets)
	}
	seen := make(map[string]bool, len(items))
	for i, p := range items {
		name := strings.TrimSpace(p.Name)
		if name == "" {
			return fmt.Errorf("第 %d 条筛选预设缺少名称", i+1)
		}
		if seen[name] {
			return fmt.Errorf("筛选预设名称 %q 重复", name)
		}
		seen[name] = true
		if strings.TrimSpace(p.Query) == "" {
			return fmt.Errorf("筛选预设 %q 的查询为空", name)
		}
	}
	return nil
}

// ProxyConfig is a portable "preset": everything a debugging session is
// configured with, except the captured sessions themselves. Rules and
// breakpoints keep their IDs so a re-import restores the exact same list.
type ProxyConfig struct {
	Version      int              `json:"version"`
	Rules        []Rule           `json:"rules,omitempty"`
	Breakpoints  []BreakpointRule `json:"breakpoints,omitempty"`
	MITMAllow    []string         `json:"mitm_allow,omitempty"`
	MITMBypass   []string         `json:"mitm_bypass,omitempty"`
	Throttle     Throttle         `json:"throttle,omitempty"`
	NoCaching    bool             `json:"no_caching,omitempty"`
	BlockCookies bool             `json:"block_cookies,omitempty"`
	Filters      []FilterPreset   `json:"filters,omitempty"`
	// ClientCerts are path-only rules for mTLS origins. Nil means "unset"
	// so a v1 preset never clears pairs configured by -client-certs.
	ClientCerts []ClientCertRule `json:"client_certs,omitempty"`
	// WSInjects are declarative WebSocket frame injection rules.
	WSInjects []WSFrameRule `json:"ws_injects,omitempty"`
	// Scripts / Mocks are the JS rule engine and the declarative mock set.
	// Nil means "unset", so an older preset never clears scripts installed
	// by -scripts or mocks installed by -mocks.
	Scripts []ScriptRule `json:"scripts,omitempty"`
	Mocks   []MockRule   `json:"mocks,omitempty"`
	// Upstream is the external proxy chain. A nil pointer means "unset", so
	// loading a v1 preset never clears a chain configured by -upstream.
	Upstream *UpstreamConfig `json:"upstream,omitempty"`
	// TUN is the global-capture device config. Like Upstream, nil means
	// "unset": a v1 preset never disables a device configured by -tun.
	TUN *TUNConfig `json:"tun,omitempty"`
}

// filterPresetState is guarded separately from the other proxy settings:
// the GUI cycles presets on the UI thread while a capture goroutine may read
// the config set for diagnostics.
type filterPresetState struct {
	mu    sync.RWMutex
	items []FilterPreset
}

func (s *filterPresetState) set(items []FilterPreset) {
	out := make([]FilterPreset, len(items))
	copy(out, items)
	s.mu.Lock()
	s.items = out
	s.mu.Unlock()
}

func (s *filterPresetState) list() []FilterPreset {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return append([]FilterPreset(nil), s.items...)
}

func (s *filterPresetState) lookup(name string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.items {
		if strings.EqualFold(strings.TrimSpace(p.Name), strings.TrimSpace(name)) {
			return p.Query, true
		}
	}
	return "", false
}

// SetFilterPresets installs the saved queries after validating the whole set.
func (p *Proxy) SetFilterPresets(items []FilterPreset) error {
	if err := validateFilterPresets(items); err != nil {
		return err
	}
	p.filterPresets.set(items)
	return nil
}

// FilterPresets returns a detached copy for editors and config exports.
func (p *Proxy) FilterPresets() []FilterPreset { return p.filterPresets.list() }

// FilterPreset resolves a saved query by name, case-insensitively.
func (p *Proxy) FilterPreset(name string) (string, bool) {
	return p.filterPresets.lookup(name)
}

// Config returns a detached snapshot of the live configuration.
func (p *Proxy) Config() ProxyConfig {
	allow, bypass := p.MITMHosts()
	cfg := ProxyConfig{
		Version:      ConfigVersion,
		Rules:        p.Rules.List(),
		Breakpoints:  p.Breakpoints.List(),
		MITMAllow:    allow,
		MITMBypass:   bypass,
		Throttle:     p.Throttle(),
		NoCaching:    p.NoCaching(),
		BlockCookies: p.BlockCookies(),
		Filters:      p.FilterPresets(),
		ClientCerts:  p.ClientCerts(),
		WSInjects:    p.WSFrameRules(),
		Scripts:      p.Scripts.List(),
		Mocks:        p.Mocks.List(),
	}
	up := p.Upstream()
	cfg.Upstream = &up
	tun := p.TUN()
	cfg.TUN = &tun
	return cfg
}

// ApplyConfig validates the whole document before touching any live state,
// then installs it as one batch. A malformed rule cannot leave the proxy with
// new rules but stale breakpoints.
func (p *Proxy) ApplyConfig(cfg ProxyConfig) error {
	if cfg.Version > ConfigVersion {
		return fmt.Errorf("配置集版本 %d 高于当前支持的 %d", cfg.Version, ConfigVersion)
	}
	if err := cfg.Throttle.Validate(); err != nil {
		return fmt.Errorf("配置集节流无效: %w", err)
	}
	for i := range cfg.Rules {
		if err := cfg.Rules[i].Validate(); err != nil {
			return fmt.Errorf("配置集第 %d 条规则无效: %w", i+1, err)
		}
	}
	for i := range cfg.Breakpoints {
		if err := cfg.Breakpoints[i].Validate(); err != nil {
			return fmt.Errorf("配置集第 %d 条断点无效: %w", i+1, err)
		}
	}
	if err := validateFilterPresets(cfg.Filters); err != nil {
		return fmt.Errorf("配置集筛选预设无效: %w", err)
	}
	if _, _, err := validateClientCertRules(cfg.ClientCerts); err != nil {
		return fmt.Errorf("配置集客户端证书无效: %w", err)
	}
	if err := validateWSFrameRules(cfg.WSInjects); err != nil {
		return fmt.Errorf("配置集 WS 注入规则无效: %w", err)
	}
	if len(cfg.Scripts) > maxScripts {
		return fmt.Errorf("配置集脚本过多（%d > %d）", len(cfg.Scripts), maxScripts)
	}
	if len(cfg.Mocks) > maxMocks {
		return fmt.Errorf("配置集 mock 过多（%d > %d）", len(cfg.Mocks), maxMocks)
	}
	for i := range cfg.Scripts {
		if err := cfg.Scripts[i].Validate(); err != nil {
			return fmt.Errorf("配置集第 %d 条脚本无效: %w", i+1, err)
		}
	}
	for i := range cfg.Mocks {
		if err := cfg.Mocks[i].Validate(); err != nil {
			return fmt.Errorf("配置集第 %d 条 mock 无效: %w", i+1, err)
		}
	}
	if cfg.Upstream != nil {
		if err := cfg.Upstream.Validate(); err != nil {
			return fmt.Errorf("配置集上游代理无效: %w", err)
		}
	}
	if cfg.TUN != nil {
		if err := cfg.TUN.Normalised().Validate(); err != nil {
			return fmt.Errorf("配置集 TUN 无效: %w", err)
		}
	}
	return p.applyConfigValidated(cfg, p.Config())
}

// applyConfigValidated installs the batch and restores the previous snapshot
// when any single step fails, so a preset is all-or-nothing from the product's
// point of view even though RuleSet / BreakpointManager / Proxy are separate
// objects with separate locks.
func (p *Proxy) applyConfigValidated(cfg, prev ProxyConfig) error {
	if err := p.Rules.Replace(cfg.Rules); err != nil {
		return fmt.Errorf("配置集规则写入失败: %w", p.restoreConfig(prev, err))
	}
	if err := p.Breakpoints.Replace(cfg.Breakpoints); err != nil {
		return fmt.Errorf("配置集断点写入失败: %w", p.restoreConfig(prev, err))
	}
	p.SetMITMHosts(cfg.MITMAllow, cfg.MITMBypass)
	if err := p.SetThrottle(cfg.Throttle); err != nil {
		return fmt.Errorf("配置集节流写入失败: %w", p.restoreConfig(prev, err))
	}
	p.SetTools(cfg.NoCaching, cfg.BlockCookies)
	_ = p.SetFilterPresets(cfg.Filters) // already validated by ApplyConfig
	if cfg.ClientCerts != nil {
		if err := p.SetClientCerts(cfg.ClientCerts); err != nil {
			return fmt.Errorf("配置集客户端证书写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	if cfg.WSInjects != nil {
		if err := p.SetWSFrameRules(cfg.WSInjects); err != nil {
			return fmt.Errorf("配置集 WS 注入规则写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	if cfg.Scripts != nil {
		if err := p.Scripts.Replace(cfg.Scripts); err != nil {
			return fmt.Errorf("配置集脚本写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	if cfg.Mocks != nil {
		if err := p.Mocks.Replace(cfg.Mocks); err != nil {
			return fmt.Errorf("配置集 mock 写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	if cfg.Upstream != nil {
		if err := p.SetUpstream(*cfg.Upstream); err != nil {
			return fmt.Errorf("配置集上游代理写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	if cfg.TUN != nil {
		if err := p.SetTUN(*cfg.TUN); err != nil {
			return fmt.Errorf("配置集 TUN 写入失败: %w", p.restoreConfig(prev, err))
		}
	}
	return nil
}

// restoreConfig is the best-effort rollback path shared by the failure cases.
// Each Replace is itself atomic now, so a failed disk write cannot corrupt
// the in-memory half of the state we are restoring.
func (p *Proxy) restoreConfig(prev ProxyConfig, cause error) error {
	_ = p.Rules.Replace(prev.Rules)
	_ = p.Breakpoints.Replace(prev.Breakpoints)
	p.SetMITMHosts(prev.MITMAllow, prev.MITMBypass)
	_ = p.SetThrottle(prev.Throttle)
	p.SetTools(prev.NoCaching, prev.BlockCookies)
	_ = p.SetFilterPresets(prev.Filters)
	_ = p.SetClientCerts(prev.ClientCerts)
	_ = p.SetWSFrameRules(prev.WSInjects)
	_ = p.Scripts.Replace(prev.Scripts)
	_ = p.Mocks.Replace(prev.Mocks)
	if prev.Upstream != nil {
		_ = p.SetUpstream(*prev.Upstream)
	}
	if prev.TUN != nil {
		_ = p.SetTUN(*prev.TUN)
	}
	return cause
}

// ExportConfig writes the live configuration as indented JSON.
func (p *Proxy) ExportConfig(path string) error {
	data, err := json.MarshalIndent(p.Config(), "", "  ")
	if err != nil {
		return fmt.Errorf("序列化配置集失败: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	if err := atomicWriteFile(path, append(data, '\n'), 0600); err != nil {
		return fmt.Errorf("写入配置集失败: %w", err)
	}
	return nil
}

// ImportConfig reads and applies a preset. Unlike Rules.Load, a missing file
// is an error: silently starting with default settings would hide a typo in a
// scripted deployment.
func (p *Proxy) ImportConfig(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("读取配置集失败: %w", err)
	}
	var cfg ProxyConfig
	if err := json.Unmarshal(data, &cfg); err != nil {
		return fmt.Errorf("解析配置集失败: %w", err)
	}
	return p.ApplyConfig(cfg)
}
