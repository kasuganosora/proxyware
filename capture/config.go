package capture

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

// ConfigVersion is bumped when a field changes meaning. An unversioned (0)
// file is accepted as v1 so hand-written presets stay usable.
const ConfigVersion = 1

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
}

// Config returns a detached snapshot of the live configuration.
func (p *Proxy) Config() ProxyConfig {
	allow, bypass := p.MITMHosts()
	return ProxyConfig{
		Version:      ConfigVersion,
		Rules:        p.Rules.List(),
		Breakpoints:  p.Breakpoints.List(),
		MITMAllow:    allow,
		MITMBypass:   bypass,
		Throttle:     p.Throttle(),
		NoCaching:    p.NoCaching(),
		BlockCookies: p.BlockCookies(),
	}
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
