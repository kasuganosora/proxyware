package capture

import (
	"net"
	"net/url"
	"strings"
	"testing"
	"time"
)

// A preferred physical egress must never be a virtual/loopback interface:
// binding our own sockets there is the self-loop, not the guard against it.
func TestPreferredEgressRejectsVirtualAndLoopback(t *testing.T) {
	for _, name := range []string{"utun9", "tun0", "wg0", "tap0"} {
		c := DefaultTUNConfig()
		c.Interface = name
		if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "虚拟接口") {
			t.Errorf("interface %q accepted as a physical egress: %v", name, err)
		}
		if _, ok := egressFromInterface(name); ok {
			t.Errorf("egressFromInterface accepted virtual device %q", name)
		}
	}
	ifs, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range ifs {
		if it.Flags&net.FlagLoopback != 0 {
			if _, ok := egressFromInterface(it.Name); ok {
				t.Errorf("egressFromInterface accepted loopback %q", it.Name)
			}
			break
		}
	}
}

// SOCKS5 upstreams take a proxy.Dialer instead of DialContext. Their forward
// dial must still go through the guarded path, otherwise outbound rules and
// the "no physical egress" refusal are silently skipped.
func TestSOCKS5ForwardDialerHonoursOutboundRules(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	u, err := url.Parse("socks5://198.51.100.9:1080")
	if err != nil {
		t.Fatal(err)
	}
	p.upstream.set(UpstreamConfig{Enabled: true, URL: u.String()}, u)
	blockAll, err := compileTUNRules([]TUNRule{{Action: TUNRuleBlock}}, true)
	if err != nil {
		t.Fatal(err)
	}
	p.tun.compiled.Store(&tunRuntimeRules{
		outbound: blockAll, bind: true,
		egress: tunEgress{Name: "en-test", Index: 4, IP: net.ParseIP("192.0.2.9")},
	})
	_, err = p.dialUpstream("198.51.100.4:443")
	if err == nil || !strings.Contains(err.Error(), "出站规则已阻止") {
		t.Fatalf("SOCKS5 forward dial bypassed the outbound rules: %v", err)
	}
	if got := p.tun.ruleBlocks.Load(); got != 1 {
		t.Errorf("blocked SOCKS5 hop not counted: %d", got)
	}

	// With no usable physical egress the guarded path refuses the dial
	// instead of letting a raw net.Dialer create the packet storm.
	p.tun.compiled.Store(&tunRuntimeRules{bind: true})
	_, err = p.dialUpstream("198.51.100.4:443")
	if err == nil || !strings.Contains(err.Error(), "无法确定物理出口接口") {
		t.Errorf("SOCKS5 forward dial bypassed the loop guard: %v", err)
	}
}

// The automatic self endpoints (listener / external proxy hop) must appear in
// the printed exclusion routes, not only in the runtime dial snapshot.
func TestTUNExclusionsForAddsNumericSelfEndpoints(t *testing.T) {
	c := DefaultTUNConfig()
	c.Exclude = []string{"192.0.2.1"}
	merged := TUNExclusionsFor(c, "198.51.100.77:8888", "http://203.0.113.53:3128")
	for _, want := range []string{"192.0.2.1", "198.51.100.77", "203.0.113.53"} {
		found := false
		for _, v := range merged {
			found = found || v == want
		}
		if !found {
			t.Errorf("merged exclusions missing %q: %v", want, merged)
		}
	}
	// Loopback and hostnames cannot become route commands.
	loop := TUNExclusionsFor(TUNConfig{}, "127.0.0.1:8888", "http://proxy.example.com:3128")
	if len(loop) != 0 {
		t.Errorf("loopback / hostname became a printed route: %v", loop)
	}
	c.Exclude = merged
	guide := TUNGuide(c)
	for _, want := range []string{"198.51.100.77", "203.0.113.53", "自动识别的本机端点", "出站规则同时作用于"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide missing %q:\n%s", want, guide)
		}
	}
}

// Rule counters prove the ordered lists fire on real traffic and must survive
// a config swap, so an editor cannot erase the evidence by saving again.
func TestTUNRuleCountersAreObservableAndDurable(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	c.Inbound = []TUNRule{{Action: TUNRuleDirect, Ports: []string{"443"}}}
	c.Outbound = []TUNRule{{Action: TUNRuleBlock, Hosts: []string{"198.51.100.0/24"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	if action := p.inboundAction([4]byte{10, 0, 0, 2}, [4]byte{93, 184, 216, 34}, 50000, 443); action != TUNRuleDirect {
		t.Fatalf("inbound action = %q", action)
	}
	if _, err := p.dialOutboundAddr("198.51.100.4:443", time.Second); err == nil {
		t.Fatal("blocked dial succeeded")
	}
	rt := p.TUNStatus()
	st := p.Status()
	if rt.RuleHits != 1 || rt.RuleBlocks != 1 || st.TUNRuleHits != 1 || st.TUNRuleBlocks != 1 {
		t.Errorf("rule counters not exposed: runtime=%+v status=%+v", rt, st)
	}
	if err := p.SetTUN(DefaultTUNConfig()); err != nil {
		t.Fatal(err)
	}
	if after := p.Status(); after.TUNRuleHits != 1 || after.TUNRuleBlocks != 1 {
		t.Errorf("config swap reset rule evidence: %+v", after)
	}
}
