package capture

import (
	"fmt"
	"net"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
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
//
// Exclude lists the addresses this process (and other local services) must
// reach directly: the physical gateway, the external proxy, DNS resolvers.
// Inbound/Outbound rules decide what to do with captured connections and with
// our own dials; see tun_rules.go for the exact action semantics.
type TUNConfig struct {
	Enabled   bool      `json:"enabled,omitempty"`
	Name      string    `json:"name,omitempty"`
	Address   string    `json:"address,omitempty"`
	MTU       int       `json:"mtu,omitempty"`
	DNS       []string  `json:"dns,omitempty"`
	Routes    []string  `json:"routes,omitempty"`
	Exclude   []string  `json:"exclude,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Inbound   []TUNRule `json:"inbound,omitempty"`
	Outbound  []TUNRule `json:"outbound,omitempty"`
	// UDP enables the DNS proxy and datagram forwarding. Nil keeps the old
	// IPv4/TCP-only behaviour so existing config sets are unchanged.
	UDP *TUNUDPConfig `json:"udp,omitempty"`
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
		// DNS is deliberately empty. The stack only handles IPv4/TCP and
		// does not answer DNS, so pointing the machine at the virtual
		// gateway would break name resolution as soon as routes are added.
		// Operators opt in with -tun-dns and a resolver off the device.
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
		ip := net.ParseIP(strings.TrimSpace(d))
		if ip == nil || ip.To4() == nil {
			return fmt.Errorf("TUN DNS %q 不是合法 IPv4 地址", d)
		}
	}
	if len(c.Routes) > maxTUNRoutes {
		return fmt.Errorf("TUN 路由过多（%d > %d）", len(c.Routes), maxTUNRoutes)
	}
	for _, r := range c.Routes {
		ip, _, err := net.ParseCIDR(strings.TrimSpace(r))
		if err != nil || ip.To4() == nil {
			return fmt.Errorf("TUN 路由 %q 不是合法 IPv4 CIDR", r)
		}
	}
	if _, err := parseTUNExclusions(c.Exclude); err != nil {
		return err
	}
	if strings.TrimSpace(c.Interface) != "" {
		name := strings.TrimSpace(c.Interface)
		if len(name) > 32 {
			return fmt.Errorf("TUN 物理出口接口名过长")
		}
		for _, r := range name {
			if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || r == '.' {
				continue
			}
			return fmt.Errorf("TUN 物理出口接口名 %q 含非法字符", name)
		}
		if isVirtualTUN(name) {
			return fmt.Errorf("TUN 物理出口接口 %q 是虚拟接口，绑定它会导致自身出站回环", name)
		}
	}
	if _, err := compileTUNRules(c.Inbound, false); err != nil {
		return err
	}
	if _, err := compileTUNRules(c.Outbound, true); err != nil {
		return err
	}
	if c.UDP != nil {
		if err := c.UDP.Normalised().Validate(); err != nil {
			return err
		}
	}
	return nil
}

// Normalised fills in the platform defaults for fields the operator left
// empty, so a config set with only {"enabled":true} is still usable.
func (c TUNConfig) Normalised() TUNConfig {
	d := DefaultTUNConfig()
	out := TUNConfig{
		Enabled:   c.Enabled,
		Name:      strings.TrimSpace(c.Name),
		Address:   strings.TrimSpace(c.Address),
		MTU:       c.MTU,
		DNS:       cleanTUNList(c.DNS),
		Routes:    cleanTUNList(c.Routes),
		Exclude:   cleanTUNList(c.Exclude),
		Interface: strings.TrimSpace(c.Interface),
		Inbound:   append([]TUNRule(nil), c.Inbound...),
		Outbound:  append([]TUNRule(nil), c.Outbound...),
	}
	if c.UDP != nil {
		udp := c.UDP.Normalised()
		out.UDP = &udp
	}
	for i := range out.Inbound {
		out.Inbound[i].Hosts = cleanTUNList(out.Inbound[i].Hosts)
		out.Inbound[i].Ports = cleanTUNList(out.Inbound[i].Ports)
	}
	for i := range out.Outbound {
		out.Outbound[i].Hosts = cleanTUNList(out.Outbound[i].Hosts)
		out.Outbound[i].Ports = cleanTUNList(out.Outbound[i].Ports)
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
	if err != nil || ip.To4() == nil {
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

// tunCommands returns the privileged commands an operator would run to add
// or remove the routes. No routing change is executed by this process: it is
// a persistent, machine-wide change and belongs behind an explicit operator
// action. The egress is discovered read-only (route inspection commands only)
// so exclusion routes name a real physical gateway instead of a guess.
func tunCommands(c TUNConfig, enable bool) [][]string {
	c = c.Normalised()
	return tunCommandsWithEgress(c, enable, detectTUNEgress(c.Interface))
}

func tunCommandsWithEgress(c TUNConfig, enable bool, e tunEgress) [][]string {
	switch runtime.GOOS {
	case "darwin":
		return darwinTUNCommands(c, enable, e)
	case "linux":
		return linuxTUNCommands(c, enable, e)
	default:
		return nil
	}
}

const (
	physicalGatewayPlaceholder   = "<物理网关>"
	physicalInterfacePlaceholder = "<物理接口>"
)

// tunExclusionTargets normalises the exclude list into host/net selectors.
func tunExclusionTargets(list []string) []string {
	out := make([]string, 0, len(list))
	for _, v := range list {
		s := strings.TrimSpace(v)
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

func tunTargetIsHost(s string) bool { return net.ParseIP(s) != nil }

// darwinTUNDNSService is the network service name used in the operator
// guide. It is a documented placeholder: the guide tells the operator how to
// replace it with the real one, and nothing here is executed automatically.
const darwinTUNDNSService = "Wi-Fi"

// darwinExclusionCommands keeps self/addressed services on the physical
// route. These are more specific than the two /1 capture routes, so they win
// on longest-prefix match and are removed in reverse on shutdown.
func darwinExclusionCommands(c TUNConfig, e tunEgress, enable bool) [][]string {
	var out [][]string
	gw := e.Gateway
	if gw == "" {
		gw = physicalGatewayPlaceholder
	}
	iface := e.Name
	if iface == "" {
		iface = physicalInterfacePlaceholder
	}
	for _, target := range tunExclusionTargets(c.Exclude) {
		kind := "-net"
		if tunTargetIsHost(target) {
			kind = "-host"
		}
		if !enable {
			out = append(out, []string{"sudo", "route", "-n", "delete", kind, target})
			continue
		}
		if e.Gateway != "" {
			out = append(out, []string{"sudo", "route", "-n", "add", kind, target, gw})
		} else {
			// No gateway could be read from the kernel: on-link hosts work
			// with -interface; off-link ones need the real gateway filled in.
			out = append(out, []string{"sudo", "route", "-n", "add", kind, target, "-interface", iface})
		}
	}
	return out
}

func darwinTUNCommands(c TUNConfig, enable bool, e tunEgress) [][]string {
	name, gw := c.Name, c.Gateway()
	var out [][]string
	if !enable {
		for _, r := range c.Routes {
			out = append(out, []string{"sudo", "route", "-n", "delete", "-net", r, "-interface", name})
		}
		out = append(out, darwinExclusionCommands(c, e, false)...)
		// DNS is a machine-wide setting: leaving the virtual resolver in
		// place after the routes are gone breaks name resolution.
		if len(c.DNS) > 0 {
			out = append(out, []string{"sudo", "networksetup", "-setdnsservers", darwinTUNDNSService, "empty"})
		}
		return out
	}
	out = append(out, []string{"sudo", "ifconfig", name, "inet", gw, gw, "up"})
	out = append(out, darwinExclusionCommands(c, e, true)...)
	for _, r := range c.Routes {
		out = append(out, []string{"sudo", "route", "-n", "add", "-net", r, "-interface", name})
	}
	if len(c.DNS) > 0 {
		out = append(out, append([]string{"sudo", "networksetup", "-setdnsservers", darwinTUNDNSService}, c.DNS...))
	}
	return out
}

func linuxExclusionCommands(c TUNConfig, e tunEgress, enable bool) [][]string {
	var out [][]string
	iface := e.Name
	if iface == "" {
		iface = physicalInterfacePlaceholder
	}
	for _, target := range tunExclusionTargets(c.Exclude) {
		if !enable {
			out = append(out, []string{"sudo", "ip", "route", "del", target})
			continue
		}
		if e.Gateway != "" {
			out = append(out, []string{"sudo", "ip", "route", "add", target, "via", e.Gateway, "dev", iface})
		} else {
			out = append(out, []string{"sudo", "ip", "route", "add", target, "dev", iface})
		}
	}
	return out
}

func linuxTUNCommands(c TUNConfig, enable bool, e tunEgress) [][]string {
	name := c.Name
	if _, _, err := net.ParseCIDR(c.Address); err != nil {
		return nil
	}
	if !enable {
		out := linuxExclusionCommands(c, e, false)
		return append(out, []string{"sudo", "ip", "link", "del", name})
	}
	out := [][]string{
		{"sudo", "ip", "tuntap", "add", "dev", name, "mode", "tun"},
		// Assign the interface address, not the network address: the latter
		// would make the gateway/DNS point at a host that does not exist.
		{"sudo", "ip", "addr", "add", strings.TrimSpace(c.Address), "dev", name},
		{"sudo", "ip", "link", "set", name, "up", "mtu", strconv.Itoa(c.MTU)},
	}
	out = append(out, linuxExclusionCommands(c, e, true)...)
	for _, r := range c.Routes {
		out = append(out, []string{"sudo", "ip", "route", "add", r, "dev", name})
	}
	return out
}

// TUNExclusionsFor adds the automatically recognised self endpoints to a
// config's exclude list. CLI wiring uses it before printing the guide so the
// commands also cover other local services, not just this process's sockets.
func TUNExclusionsFor(c TUNConfig, listenAddr, upstreamURL string) []string {
	return tunMergedExclusions(c.Exclude, listenAddr, upstreamURL)
}

// TUNGuide is the read-only, copy-pasteable setup guide. It deliberately does
// not mention any host-specific service name beyond a documented placeholder,
// so it is safe to print in CI logs.
func TUNGuide(c TUNConfig) string {
	c = c.Normalised()
	e := detectTUNEgress(c.Interface)
	var b strings.Builder
	fmt.Fprintf(&b, "TUN 全局捕获：%s · %s · MTU %d\n", c.Name, c.Address, c.MTU)
	if len(c.DNS) > 0 {
		fmt.Fprintf(&b, "DNS：%s\n", strings.Join(c.DNS, ", "))
	} else if c.UDP != nil && c.UDP.Enabled && c.UDP.DNS {
		fmt.Fprintf(&b, "DNS：把系统 DNS 指向虚拟网关 %s（本程序在 UDP/53 提供 DNS 代理）\n", c.Gateway())
	} else {
		b.WriteString("DNS：保持系统现有配置（本程序不提供 DNS 服务）\n")
	}
	if e.Name != "" {
		ip := "无 IPv4 地址"
		if e.IP != nil {
			ip = e.IP.String()
		}
		fmt.Fprintf(&b, "物理出口：%s · 本机 %s\n", e.Name, ip)
	} else {
		b.WriteString("物理出口：未探测到（自身出站连接会被拒绝，请用 -tun-interface 指定）\n")
	}
	if len(c.Exclude) > 0 {
		fmt.Fprintf(&b, "排除地址（直连优先路由，含自动识别的本机端点）：%s\n", strings.Join(c.Exclude, ", "))
	} else {
		b.WriteString("排除地址：无（仅本程序自身出站自动绑定物理出口，其它服务请用 -tun-exclude 配置）\n")
	}
	fmt.Fprintf(&b, "进站规则 %d 条 · 出站规则 %d 条（capture/direct/block，出站不允许 capture）\n",
		len(c.Inbound), len(c.Outbound))
	b.WriteString("出站规则同时作用于 TUN 透传与解密后由本程序发起的连接，进站 direct 也会被出站规则约束。\n")
	if !TUNSupported() {
		b.WriteString("当前平台需要第三方 TUN 驱动（例如 Windows 的 WinTun），本程序不自动安装驱动。\n")
		return b.String()
	}
	b.WriteString("开启（需管理员权限，本程序默认不修改系统设置）：\n")
	for _, cmd := range tunCommandsWithEgress(c, true, e) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	b.WriteString("关闭：\n")
	for _, cmd := range tunCommandsWithEgress(c, false, e) {
		b.WriteString("  " + strings.Join(cmd, " ") + "\n")
	}
	if runtime.GOOS == "darwin" {
		b.WriteString("macOS 的 utun 编号由内核分配，命令里的名称仅作对照；以实际创建的接口为准。\n")
		b.WriteString("若网络服务不是 " + darwinTUNDNSService +
			"，用 networksetup -listallnetworkservices 查看名称并替换上面命令里的服务名。\n")
	}
	if e.Gateway == "" && len(c.Exclude) > 0 {
		b.WriteString("排除路由里的物理网关/接口请先用 route -n get default（macOS）或 ip route（Linux）确认后替换。\n")
	}
	if c.UDP != nil && c.UDP.Enabled {
		fmt.Fprintf(&b, "UDP：DNS 代理 %s · 数据报透传 %s · QUIC %s\n",
			map[bool]string{true: "开启", false: "关闭"}[c.UDP.DNS],
			map[bool]string{true: "开启", false: "关闭"}[c.UDP.Forward],
			map[bool]string{true: "阻断（促使降级 TCP）", false: "原样透传"}[c.UDP.BlockQUIC])
		if c.UDP.DNS {
			resolvers := c.UDP.Resolvers
			if len(resolvers) == 0 {
				resolvers = systemResolvers()
			}
			fmt.Fprintf(&b, "DNS 解析器（走物理出口）：%s\n", strings.Join(resolvers, ", "))
			b.WriteString("把系统 DNS 指向虚拟网关即可；AAAA 一律回空答案，避免 IPv6 绕过捕获。\n")
		}
	} else {
		b.WriteString("UDP：未启用，虚拟接口上的 UDP 数据报会被丢弃（含 DNS）。\n")
	}
	b.WriteString("限制：不支持 IPv6、分片与 QUIC 解密；QUIC 只能透传或按规则阻断。\n")
	b.WriteString("回环防护：本程序自身发起的所有出站连接绑定物理出口，不依赖上面的排除路由；排除路由供其它进程与服务使用。\n")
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
	// UDP half: QUIC stays opaque and is never decrypted.
	UDPPacketsIn  uint64
	UDPPacketsOut uint64
	UDPDropped    uint64
	DNSQueries    uint64
	QUICBlocked   uint64
}

// TUNRuntime is the live device state. A config may be enabled without a
// running device (missing privileges, no driver); the error explains why.
type TUNRuntime struct {
	Running bool
	Name    string
	State   string // 关闭 / 未启动 / 运行中 / 异常
	Error   string
	Stats   TUNStats
	// Egress is the physical interface self-initiated sockets are bound to.
	// Empty means the loop guard cannot be installed.
	Egress string
	// InboundRules / OutboundRules are counts for the status row, not the
	// rules themselves (which live in the compiled runtime snapshot).
	InboundRules  int
	OutboundRules int
	// RuleHits / RuleBlocks / RuleDirects are the observable proof that the
	// ordered rule lists actually fire on real traffic, not just validate.
	RuleHits    uint64
	RuleBlocks  uint64
	RuleDirects uint64
}

// tunState separates the configuration (edited from the GUI thread) from the
// device owned by the packet goroutines.
type tunState struct {
	mu      sync.RWMutex
	cfg     TUNConfig
	runtime TUNRuntime
	dev     tunDevice
	stack   *tunStack
	// compiled is swapped as one unit by SetTUN/StartTUN; the packet path
	// and every self-initiated dial read it without taking mu.
	compiled atomic.Pointer[tunRuntimeRules]
	// Rule counters live here (not in the compiled snapshot) so swapping a
	// config never resets the evidence of what the previous rules did.
	ruleHits    atomic.Uint64
	ruleBlocks  atomic.Uint64
	ruleDirects atomic.Uint64
}

func (s *tunState) config() TUNConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.cfg
	out.DNS = append([]string(nil), s.cfg.DNS...)
	out.Routes = append([]string(nil), s.cfg.Routes...)
	out.Exclude = append([]string(nil), s.cfg.Exclude...)
	out.Inbound = copyTUNRules(s.cfg.Inbound)
	out.Outbound = copyTUNRules(s.cfg.Outbound)
	if s.cfg.UDP != nil {
		udp := s.cfg.UDP.Normalised()
		out.UDP = &udp
	}
	return out
}

func copyTUNRules(in []TUNRule) []TUNRule {
	if len(in) == 0 {
		return nil
	}
	out := make([]TUNRule, len(in))
	for i := range in {
		out[i] = TUNRule{
			Action: in[i].Action,
			Hosts:  append([]string(nil), in[i].Hosts...),
			Ports:  append([]string(nil), in[i].Ports...),
		}
	}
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
	out.RuleHits = s.ruleHits.Load()
	out.RuleBlocks = s.ruleBlocks.Load()
	out.RuleDirects = s.ruleDirects.Load()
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
	// Compile before installing: a bad rule set must not leave the live dial
	// path with a half-updated snapshot.
	egress := detectTUNEgress(clean.Interface)
	if err := p.compileAndStore(clean, egress); err != nil {
		return err
	}
	p.tun.setConfig(clean)
	p.tun.mu.Lock()
	p.tun.runtime.Egress = egress.Name
	p.tun.runtime.InboundRules, p.tun.runtime.OutboundRules = len(clean.Inbound), len(clean.Outbound)
	p.tun.mu.Unlock()
	// Disabling global capture must not leave a device capturing traffic
	// while the status row looks switched off. Starting stays explicit.
	if !clean.Enabled {
		return p.StopTUN()
	}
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
	// Refresh the physical egress before the operator can install the
	// capture routes: afterwards a route-selection probe would pick the
	// virtual device and silently bind our own sockets back into it.
	egress := detectTUNEgress(cfg.Interface)
	if !egress.valid() {
		err := fmt.Errorf("无法确定物理出口接口，拒绝启动可能形成回环的 TUN 设备")
		p.tun.runtime.State, p.tun.runtime.Error = "异常", err.Error()
		return err
	}
	if err := p.compileAndStore(cfg, egress); err != nil {
		p.tun.runtime.State, p.tun.runtime.Error = "异常", err.Error()
		return err
	}
	p.tun.runtime.Egress = egress.Name
	dev, err := openTUNDevice(cfg)
	if err != nil {
		p.tun.runtime.State, p.tun.runtime.Error = "异常", err.Error()
		return fmt.Errorf("打开 TUN 设备失败: %w", err)
	}
	stack := newTUNStack(dev, cfg.MTU)
	stack.onExit = func(err error) { p.onTUNDeviceExit(dev, err) }
	stack.inbound = p.inboundAction
	if cfg.UDP != nil && cfg.UDP.Enabled {
		var gw [4]byte
		if ip := net.ParseIP(cfg.Gateway()); ip != nil {
			copy(gw[:], ip.To4())
		}
		stack.udp = newTUNUDPForwarder(p, stack, cfg.UDP.Normalised(), gw)
	}
	go stack.readLoop()
	go p.serveTUNStack(stack)
	p.tun.dev, p.tun.stack = dev, stack
	p.tun.runtime.Running, p.tun.runtime.State, p.tun.runtime.Error = true, "运行中", ""
	p.tun.runtime.Name = dev.Name()
	return nil
}

// onTUNDeviceExit records an unexpected read failure. StopTUN clears tun.dev
// before closing the device, so a deliberate shutdown never looks like an
// error. The failed device is closed here (once) so StartTUN can retry.
func (p *Proxy) onTUNDeviceExit(dev tunDevice, err error) {
	p.tun.mu.Lock()
	if p.tun.dev != dev {
		p.tun.mu.Unlock()
		return
	}
	stack := p.tun.stack
	p.tun.dev, p.tun.stack = nil, nil
	p.tun.runtime.Running, p.tun.runtime.State = false, "异常"
	if err != nil {
		p.tun.runtime.Error = "TUN 设备读取失败: " + err.Error()
	} else {
		p.tun.runtime.Error = "TUN 设备已停止"
	}
	p.tun.mu.Unlock()
	if stack != nil {
		_ = stack.Close()
	}
}

// StopTUN closes the device and every connection owned by its stack. The
// stack owns the single dev.Close; closing it again here would surface a
// "use of closed file" error on real OS descriptors.
//
// The compiled loop guard intentionally stays installed: routes are managed
// by the operator, so they may still point at the virtual device after the
// process closes it. Unbinding our own dials here would send them into a
// black hole (or back into a device someone else still owns).
func (p *Proxy) StopTUN() error {
	p.tun.mu.Lock()
	dev, stack := p.tun.dev, p.tun.stack
	p.tun.dev, p.tun.stack = nil, nil
	p.tun.runtime.Running, p.tun.runtime.State, p.tun.runtime.Error = false, "关闭", ""
	p.tun.mu.Unlock()
	if stack != nil {
		return stack.Close()
	}
	if dev != nil {
		return dev.Close()
	}
	return nil
}
