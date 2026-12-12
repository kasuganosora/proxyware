package capture

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// TUNConfig describes the virtual interface used by the global capture mode.
// A TUN device receives raw IP packets from the kernel routing table, so an
// application that ignores HTTP_PROXY / system proxy settings still shows up
// in the session list.
//
// Address is an IPv4 CIDR assigned to the virtual interface itself; Routes
// are the destination networks that should be routed into it. DNS is only
// rendered into the operator guide — this package never edits OS network
// settings implicitly, exactly like SystemProxyGuide.
type TUNConfig struct {
	Enabled bool     `json:"enabled,omitempty"`
	Name    string   `json:"name,omitempty"`
	Address string   `json:"address,omitempty"`
	MTU     int      `json:"mtu,omitempty"`
	DNS     []string `json:"dns,omitempty"`
	Routes  []string `json:"routes,omitempty"`
}

const (
	defaultTUNAddress = "198.18.0.1/16" // benchmark range, avoids real LAN subnets
	defaultTUNMTU     = 1500
	maxTUNRoutes      = 16
	maxTUNDNS         = 4
)

// DefaultTUNConfig returns the platform-appropriate starting point. macOS
// allocates utun numbers itself, so Name is only a label there; Linux uses it
// as the real interface name in `ip tuntap add`.
func DefaultTUNConfig() TUNConfig {
	name := "tun0"
	if runtime.GOOS == "darwin" {
		name = "utun9"
	}
	return TUNConfig{
		Name:    name,
		Address: defaultTUNAddress,
		MTU:     defaultTUNMTU,
		DNS:     []string{"198.18.0.1"},
		// Two halves of 0.0.0.0/0 override the default route without
		// replacing it (they are more specific than /0), which is how VPN
		// clients take over traffic reversibly.
		Routes: []string{"0.0.0.0/1", "128.0.0.0/1"},
	}
}

// TUNSupported reports whether the current platform has a device opener.
// The guide is still available on unsupported platforms.
func TUNSupported() bool {
	switch runtime.GOOS {
	case "darwin", "linux":
		return true
	default:
		return false
	}
}

// Validate rejects a configuration that would open a device nobody can route
// to, or that would silently fall back to a wrong address family. A disabled
// config may keep stale values so an operator can toggle it off and back on.
func (c TUNConfig) Validate() error {
	if strings.TrimSpace(c.Name) == "" || len(c.Name) > 32 {
		return fmt.Errorf("TUN 设备名无效")
	}
	for _, r := range c.Name {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
			continue
		}
		return fmt.Errorf("TUN 设备名 %q 含非法字符", c.Name)
	}
	if c.MTU != 0 && (c.MTU < 576 || c.MTU > 65535) {
		return fmt.Errorf("TUN MTU %d 超出范围 576..65535", c.MTU)
	}
	ip, _, err := net.ParseCIDR(strings.TrimSpace(c.Address))
	if err != nil || ip.To4() == nil {
		return fmt.Errorf("TUN 地址 %q 不是合法 IPv4 CIDR", c.Address)
	}
	if len(c.DNS) > maxTUNDNS {
		return fmt.Errorf("TUN DNS 过多（%d > %d）", len(c.DNS), maxTUNDNS)
	}
	for _, d := range c.DNS {
		if net.ParseIP(strings.TrimSpace(d)) == nil {
			return fmt.Errorf("TUN DNS %q 不是合法 IP", d)
		}
	}
	if len(c.Routes) > maxTUNRoutes {
		return fmt.Errorf("TUN 路由过多（%d > %d）", len(c.Routes), maxTUNRoutes)
	}
	for _, r := range c.Routes {
		if _, _, err := net.ParseCIDR(strings.TrimSpace(r)); err != nil {
			return fmt.Errorf("TUN 路由 %q 不是合法 CIDR", r)
		}
	}
	return nil
}

// Normalised fills in the platform defaults for fields the operator left
// empty, so a config set with only {"enabled":true} is still usable.
func (c TUNConfig) Normalised() TUNConfig {
	d := DefaultTUNConfig()
	out := TUNConfig{
		Enabled: c.Enabled,
		Name:    strings.TrimSpace(c.Name),
		Address: strings.TrimSpace(c.Address),
		MTU:     c.MTU,
		DNS:     cleanTUNList(c.DNS),
		Routes:  cleanTUNList(c.Routes),
	}
	if out.Name == "" {
		out.Name = d.Name
	}
	if out.Address == "" {
		out.Address = d.Address
	}
	if out.MTU == 0 {
		out.MTU = d.MTU
	}
	if len(out.DNS) == 0 {
		out.DNS = append([]string(nil), d.DNS...)
	}
	if len(out.Routes) == 0 {
		out.Routes = append([]string(nil), d.Routes...)
	}
	return out
}

// Gateway returns the address assigned to the virtual interface.
func (c TUNConfig) Gateway() string {
	ip, _, err := net.ParseCIDR(strings.TrimSpace(c.Address))
	if err != nil {
		return ""
	}
	return ip.To4().String()
}

// Kind is the short label shared by the GUI status row and the CLI.
func (c TUNConfig) Kind() string {
	if !c.Enabled {
		return "关闭"
	}
	return "TUN"
}

func cleanTUNList(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool)
	for _, v := range in {
		s := strings.TrimSpace(v)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}

// TUNCommands returns the privileged commands an operator would run to add
// or remove the routes. Nothing here is executed: changing the routing table
// is a persistent, machine-wide change and belongs behind an explicit flag.
func TUNCommands(c TUNConfig, enable bool) [][]string {
	c = c.Normalised()
	switch runtime.GOOS {
	case "darwin":
		return darwinTUNCommands(c, enable)
	case "linux":
		return linuxTUNCommands(c, enable)
	default:
		return nil
	}
}

func darwinTUNCommands(c TUNConfig, enable bool) [][]string {
	name, gw := c.Name, c.Gateway()
	var out [][]string
	if !enable {
		for _, r := range c.Routes {
			out = append(out, []string{"sudo", "route", "-n", "delete", "-net", r, "-interface", name})
		}
		return out
	}
	out = append(out, []string{"sudo", "ifconfig", name, "inet", gw, gw, "up"})
	for _, r := range c.Routes {
		out = append(out, []string{"sudo", "route", "-n", "add", "-net", r, "-interface", name})
	}
	if len(c.DNS) > 0 {
		out = append(out, append([]string{"sudo", "networksetup", "-setdnsservers", "Wi-Fi"}, c.DNS...))
	}
	return out
}

func linuxTUNCommands(c TUNConfig, enable bool) [][]string {
	name := c.Name
	_, network, err := net.ParseCIDR(c.Address)
	if err != nil {
		return nil
	}
	if !enable {
		out := [][]string{{"sudo", "ip", "link", "del", name}}
		return out
	}
	out := [][]string{
		{"sudo", "ip", "tuntap", "add", "dev", name, "mode", "tun"},
		{"sudo", "ip", "addr", "add", network.String(), "dev", name},
		{"sudo", "ip", "link", "set", name, "up", "mtu", strconv.Itoa(c.MTU)},
	}
	for _, r := range c.Routes {
		out = append(out, []string{"sudo", "ip", "route", "add", r, "dev", name})
	}
	return out
}

// TUNGuide is the read-only, copy-pasteable setup guide. It deliberately does
// not mention any host-specific service name beyond a documented placeholder,
// so it is safe to print in CI logs.
func TUNGuide(c TUNConfig) string {
	c = c.Normalised()
	var b strings.Builder
	fmt.Fprintf(&b, "TUN 全局捕获：%s · %s · MTU %d\n", c.Name, c.Address, c.MTU)
	fmt.Fprintf(&b, "DNS：%s\n", strings.Join(c.DNS, ", "))
	if !TUNSupported() {
		b.WriteString("当前平台需要第三方 TUN 驱动（例如 Windows 的 WinTun），本程序不自动安装驱动。\n")
		return b.String()
	}
	b.WriteString("开启（需管理员权限，本程序默认不修改系统设置）：\n")
	for _, cmd := range TUNCommands(c, true) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	b.WriteString("关闭：\n")
	for _, cmd := range TUNCommands(c, false) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	if runtime.GOOS == "darwin" {
		b.WriteString("macOS 的 utun 编号由内核分配，命令里的名称仅作对照；以实际创建的接口为准。\n")
	}
	return b.String()
}

// TUNStats is the packet-level observability of a running device. The counters
// are read by the GUI status row and by -tun-status without touching the
// packet path's locks.
type TUNStats struct {
	PacketsIn   uint64
	PacketsOut  uint64
	BytesIn     uint64
	BytesOut    uint64
	Connections uint64
	Dropped     uint64
}

// TUNRuntime is the live device state. A config may be enabled without a
// running device (missing privileges, no driver); the error explains why.
type TUNRuntime struct {
	Running bool
	Name    string
	State   string // 关闭 / 未启动 / 运行中 / 异常
	Error   string
	Stats   TUNStats
}

// tunState separates the configuration (edited from the GUI thread) from the
// device owned by the packet goroutines.
type tunState struct {
	mu      sync.RWMutex
	cfg     TUNConfig
	runtime TUNRuntime
	dev     tunDevice
	stack   *tunStack
}

func (s *tunState) config() TUNConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.DNS = append([]string(nil), s.cfg.DNS...)
	out.Routes = append([]string(nil), s.cfg.Routes...)
	return out
}

func (s *tunState) setConfig(c TUNConfig) {
	s.mu.Lock()
	s.cfg = c
	switch {
	case s.dev != nil:
		// The running device is owned by StartTUN/StopTUN. A config edit must
		// not claim it was shut down while packets are still flowing.
		s.runtime.State = "运行中"
	case !c.Enabled:
		s.runtime.State = "关闭"
	default:
		s.runtime.State = "未启动"
	}
	// A freshly validated config is the operator's retry path: a previous
	// device error must not keep the status row red forever.
	if s.dev == nil {
		s.runtime.Error = ""
	}
	s.mu.Unlock()
}

func (s *tunState) running() TUNRuntime {
	s.mu.RLock()
	out := s.runtime
	stack := s.stack
	s.mu.RUnlock()
	if stack != nil {
		out.Stats = stack.stats.snapshot()
	}
	return out
}

// SetTUN installs a validated config. Opening the device stays explicit:
// StartTUN is the only path that creates a kernel interface, and the routing
// commands are never executed by the process.
func (p *Proxy) SetTUN(c TUNConfig) error {
	clean := c.Normalised()
	if err := clean.Validate(); err != nil {
		return err
	}
	p.tun.setConfig(clean)
	return nil
}

// TUN returns a detached config copy for editors and config-set exports.
func (p *Proxy) TUN() TUNConfig { return p.tun.config() }

// TUNStatus snapshots the device state without performing any I/O.
func (p *Proxy) TUNStatus() TUNRuntime { return p.tun.running() }

// ProbeTUN reports why a device cannot be opened on this machine. It is a
// capability check (platform, privileges, config), not a device probe: no
// interface is created and no routing table is touched.
func (p *Proxy) ProbeTUN() error {
	return probeTUNConfig(p.TUN())
}

// probeTUNConfig is the lock-free half. StartTUN already holds tunState.mu,
// so calling the exported ProbeTUN (which reads the config under RLock) from
// there would deadlock on the same non-reentrant mutex.
func probeTUNConfig(c TUNConfig) error {
	if !TUNSupported() {
		return fmt.Errorf("当前平台 %s 暂不支持 TUN 设备", runtime.GOOS)
	}
	if err := c.Validate(); err != nil {
		return err
	}
	if runtime.GOOS == "linux" || runtime.GOOS == "darwin" {
		if !tunHasPrivilege() {
			return fmt.Errorf("创建 TUN 设备需要管理员权限（当前进程权限不足）")
		}
	}
	return nil
}

// StartTUN opens the virtual device and starts the userspace TCP stack. The
// packet path is wired to the same exchange pipeline as the forward proxy.
// It is safe to call more than once.
func (p *Proxy) StartTUN() error {
	p.tun.mu.Lock()
	defer p.tun.mu.Unlock()
	if p.tun.dev != nil {
		return nil
	}
	cfg := p.tun.cfg
	if !cfg.Enabled {
		return fmt.Errorf("TUN 模式未启用，请先在配置里开启")
	}
	if err := probeTUNConfig(cfg); err != nil {
		p.tun.runtime.State, p.tun.runtime.Error = "异常", err.Error()
		return err
	}
	dev, err := openTUNDevice(cfg)
	if err != nil {
		p.tun.runtime.State, p.tun.runtime.Error = "异常", err.Error()
		return fmt.Errorf("打开 TUN 设备失败: %w", err)
	}
	stack := newTUNStack(dev, cfg.MTU)
	go stack.readLoop()
	go p.serveTUNStack(stack)
	p.tun.dev, p.tun.stack = dev, stack
	p.tun.runtime.Running, p.tun.runtime.State, p.tun.runtime.Error = true, "运行中", ""
	p.tun.runtime.Name = dev.Name()
	return nil
}

// StopTUN closes the device and every connection owned by its stack.
func (p *Proxy) StopTUN() error {
	p.tun.mu.Lock()
	dev, stack := p.tun.dev, p.tun.stack
	p.tun.dev, p.tun.stack = nil, nil
	p.tun.runtime.Running, p.tun.runtime.State, p.tun.runtime.Error = false, "关闭", ""
	p.tun.mu.Unlock()
	if stack != nil {
		stack.Close()
	}
	if dev == nil {
		return nil
	}
	return dev.Close()
}
