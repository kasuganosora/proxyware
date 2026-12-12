package capture

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Inbound / outbound rules decide which traffic the global capture mode
// terminates and which traffic it leaves alone. They are evaluated at two
// different points:
//
//   - Inbound rules match the TCP connection arriving at the userspace stack
//     (i.e. an application's packet that the routing table sent into the TUN
//     device). "capture" runs the full exchange pipeline, "direct" only relays
//     bytes without decrypting or rewriting, "block" rejects the SYN.
//   - Outbound rules match connections opened by this process itself (origin
//     requests, the external proxy chain, liveness probes). Every such socket
//     is bound to the physical egress; "direct" short-circuits the rule list,
//     so it acts as a whitelist ahead of a later "block". "block" refuses the
//     dial. "capture" is deliberately rejected for outbound rules: allowing
//     our own socket back into the device is exactly the self-loop this
//     subsystem exists to prevent.
//
// First matching rule wins; an empty rule list means "apply the default".
// Host patterns share the MITM wildcard matcher so "*.example.com" means the
// same thing everywhere, and IP/CIDR entries match the resolved address.
const (
	TUNRuleCapture = "capture"
	TUNRuleDirect  = "direct"
	TUNRuleBlock   = "block"

	maxTUNRules      = 32
	maxTUNRuleHosts  = 16
	maxTUNRulePorts  = 16
	maxTUNExclusions = 32
)

// TUNRule is one ordered selector/action pair. Hosts and Ports are AND'ed
// within a rule; an empty dimension matches everything.
type TUNRule struct {
	Action string   `json:"action"`
	Hosts  []string `json:"hosts,omitempty"`
	Ports  []string `json:"ports,omitempty"`
}

// TUNRuleActions returns the valid action names for editors and CLI help.
func TUNRuleActions() []string {
	return []string{TUNRuleCapture, TUNRuleDirect, TUNRuleBlock}
}

// Validate checks one rule. outbound=true rejects "capture" because our own
// dials must never be routed back into the device we are reading from.
func (r TUNRule) Validate(outbound bool) error {
	action := strings.ToLower(strings.TrimSpace(r.Action))
	if action == "" {
		action = TUNRuleCapture
	}
	switch action {
	case TUNRuleCapture, TUNRuleDirect, TUNRuleBlock:
	default:
		return fmt.Errorf("TUN 规则动作 %q 无效（可用 capture/direct/block）", r.Action)
	}
	if outbound && action == TUNRuleCapture {
		return fmt.Errorf("出站规则不允许 capture：自身出站流量进入 TUN 会形成回环")
	}
	if len(r.Hosts) > maxTUNRuleHosts {
		return fmt.Errorf("TUN 规则主机过多（%d > %d）", len(r.Hosts), maxTUNRuleHosts)
	}
	for _, h := range r.Hosts {
		s := strings.TrimSpace(strings.ToLower(h))
		if s == "" {
			return fmt.Errorf("TUN 规则主机不能为空")
		}
		if strings.ContainsAny(s, " \t;") {
			return fmt.Errorf("TUN 规则主机 %q 含非法字符", h)
		}
		if strings.Contains(s, "/") {
			ip, _, err := net.ParseCIDR(s)
			if err != nil || ip.To4() == nil {
				return fmt.Errorf("TUN 规则网段 %q 不是合法 IPv4 CIDR", h)
			}
		}
		if len(s) > 128 {
			return fmt.Errorf("TUN 规则主机过长")
		}
	}
	if len(r.Ports) > maxTUNRulePorts {
		return fmt.Errorf("TUN 规则端口过多（%d > %d）", len(r.Ports), maxTUNRulePorts)
	}
	for _, p := range r.Ports {
		if _, _, err := parseTUNPortRange(p); err != nil {
			return err
		}
	}
	return nil
}

func parseTUNPortRange(s string) (uint16, uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return 0, 65535, nil
	}
	lo, hi, ok := strings.Cut(s, "-")
	loN, err := strconv.ParseUint(strings.TrimSpace(lo), 10, 16)
	if err != nil || loN == 0 {
		return 0, 0, fmt.Errorf("TUN 规则端口 %q 无效", s)
	}
	if !ok {
		return uint16(loN), uint16(loN), nil
	}
	hiN, err := strconv.ParseUint(strings.TrimSpace(hi), 10, 16)
	if err != nil || hiN < loN {
		return 0, 0, fmt.Errorf("TUN 规则端口范围 %q 无效", s)
	}
	return uint16(loN), uint16(hiN), nil
}

type tunPortRange struct{ lo, hi uint16 }

type compiledTUNRule struct {
	action string
	nets   []*net.IPNet
	hosts  []string
	ports  []tunPortRange
}

// tunRuleSet is an immutable compiled rule list. It is stored in an
// atomic.Pointer and swapped as one unit by SetTUN, so neither the packet
// path nor the dial path ever needs a mutex.
type tunRuleSet struct {
	rules []compiledTUNRule
}

func compileTUNRules(in []TUNRule, outbound bool) (tunRuleSet, error) {
	if len(in) > maxTUNRules {
		return tunRuleSet{}, fmt.Errorf("TUN 规则过多（%d > %d）", len(in), maxTUNRules)
	}
	out := tunRuleSet{rules: make([]compiledTUNRule, 0, len(in))}
	for i := range in {
		if err := in[i].Validate(outbound); err != nil {
			return tunRuleSet{}, fmt.Errorf("第 %d 条 TUN 规则无效: %w", i+1, err)
		}
		r := compiledTUNRule{action: strings.ToLower(strings.TrimSpace(in[i].Action))}
		if r.action == "" {
			r.action = TUNRuleCapture
		}
		for _, h := range in[i].Hosts {
			s := strings.ToLower(strings.TrimSpace(h))
			switch {
			case strings.Contains(s, "/"):
				_, n, _ := net.ParseCIDR(s)
				r.nets = append(r.nets, n)
			case net.ParseIP(s) != nil:
				ip := net.ParseIP(s).To4()
				if ip == nil {
					// IPv6 is not supported by the stack; keep it as a host
					// pattern so config sets stay portable.
					r.hosts = append(r.hosts, s)
					continue
				}
				r.nets = append(r.nets, &net.IPNet{IP: ip, Mask: net.CIDRMask(32, 32)})
			default:
				r.hosts = append(r.hosts, s)
			}
		}
		for _, p := range in[i].Ports {
			lo, hi, _ := parseTUNPortRange(p)
			r.ports = append(r.ports, tunPortRange{lo: lo, hi: hi})
		}
		out.rules = append(out.rules, r)
	}
	return out, nil
}

// Match returns the action of the first matching rule, or "" for no match.
// host is the textual host (never with a port); ip may be nil for a name that
// has not been resolved yet.
func (s tunRuleSet) Match(host string, ip net.IP, port int) string {
	host = strings.ToLower(strings.Trim(host, "[]"))
	for _, r := range s.rules {
		if !tunRuleHostsMatch(r, host, ip) || !tunRulePortsMatch(r.ports, port) {
			continue
		}
		return r.action
	}
	return ""
}

func tunRuleHostsMatch(r compiledTUNRule, host string, ip net.IP) bool {
	if len(r.nets) == 0 && len(r.hosts) == 0 {
		return true
	}
	if ip4 := ip.To4(); ip4 != nil {
		for _, n := range r.nets {
			if n.Contains(ip4) {
				return true
			}
		}
	}
	for _, pattern := range r.hosts {
		if mitmHostMatches(host, pattern) {
			return true
		}
	}
	return false
}

func tunRulePortsMatch(ranges []tunPortRange, port int) bool {
	if len(ranges) == 0 {
		return true
	}
	if port < 0 || port > 65535 {
		return false
	}
	for _, r := range ranges {
		if uint16(port) >= r.lo && uint16(port) <= r.hi {
			return true
		}
	}
	return false
}

// parseTUNExclusions turns the operator's IP/CIDR list into networks used by
// both the route generator and the outbound dial guard.
func parseTUNExclusions(in []string) ([]*net.IPNet, error) {
	if len(in) > maxTUNExclusions {
		return nil, fmt.Errorf("TUN 排除地址过多（%d > %d）", len(in), maxTUNExclusions)
	}
	out := make([]*net.IPNet, 0, len(in))
	for _, v := range in {
		s := strings.TrimSpace(v)
		if ip := net.ParseIP(s); ip != nil {
			if ip4 := ip.To4(); ip4 != nil {
				out = append(out, &net.IPNet{IP: ip4, Mask: net.CIDRMask(32, 32)})
				continue
			}
			return nil, fmt.Errorf("TUN 排除地址 %q 不是 IPv4 地址", v)
		}
		ip, n, err := net.ParseCIDR(s)
		if err != nil || ip.To4() == nil {
			return nil, fmt.Errorf("TUN 排除地址 %q 不是合法 IPv4 地址或 CIDR", v)
		}
		out = append(out, n)
	}
	return out, nil
}

func tunExcluded(nets []*net.IPNet, ip net.IP) bool {
	ip4 := ip.To4()
	if ip4 == nil {
		return false
	}
	for _, n := range nets {
		if n.Contains(ip4) {
			return true
		}
	}
	return false
}
