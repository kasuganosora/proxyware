package capture

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTUNRuleActionsAreTheDocumentedSet(t *testing.T) {
	got := strings.Join(TUNRuleActions(), ",")
	if got != "capture,direct,block" {
		t.Fatalf("actions = %s", got)
	}
}

func TestTUNRuleSetMatchesHostCIDRAndPortRange(t *testing.T) {
	set, err := compileTUNRules([]TUNRule{
		{Action: TUNRuleBlock, Hosts: []string{"192.0.2.0/24"}, Ports: []string{"8000-9000"}},
		{Action: TUNRuleDirect, Hosts: []string{"*.example.com", "198.51.100.7"}, Ports: []string{"443"}},
		{Action: TUNRuleCapture},
	}, false)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		host string
		ip   net.IP
		port int
		want string
	}{
		{"192.0.2.9", net.ParseIP("192.0.2.9"), 8080, TUNRuleBlock},
		{"192.0.2.9", net.ParseIP("192.0.2.9"), 443, TUNRuleCapture}, // no CIDR+port match
		{"api.example.com", nil, 443, TUNRuleDirect},
		{"198.51.100.7", net.ParseIP("198.51.100.7"), 443, TUNRuleDirect},
		{"other.test", nil, 80, TUNRuleCapture},
		{"other.test", nil, 9001, TUNRuleCapture},
	}
	for _, tc := range cases {
		if got := set.Match(tc.host, tc.ip, tc.port); got != tc.want {
			t.Errorf("Match(%q, %v, %d) = %q, want %q", tc.host, tc.ip, tc.port, got, tc.want)
		}
	}
}

func TestTUNRuleValidationRejectsSelfLoopAndBadSelectors(t *testing.T) {
	bad := []struct {
		name string
		rule TUNRule
		out  bool
	}{
		{"outbound capture", TUNRule{Action: TUNRuleCapture}, true},
		{"empty outbound action", TUNRule{}, true},
		{"unknown action", TUNRule{Action: "drop"}, false},
		{"bad cidr", TUNRule{Action: TUNRuleDirect, Hosts: []string{"192.0.2.0/99"}}, false},
		{"bad port", TUNRule{Action: TUNRuleDirect, Ports: []string{"0"}}, false},
		{"reversed range", TUNRule{Action: TUNRuleDirect, Ports: []string{"9000-8000"}}, false},
		{"whitespace host", TUNRule{Action: TUNRuleDirect, Hosts: []string{"a b"}}, false},
	}
	for _, tc := range bad {
		if err := tc.rule.Validate(tc.out); err == nil {
			t.Errorf("%s was accepted: %+v", tc.name, tc.rule)
		}
	}
	if err := (TUNRule{Action: TUNRuleDirect, Ports: []string{"*"}}).Validate(true); err != nil {
		t.Errorf("wildcard port rejected: %v", err)
	}
	c := DefaultTUNConfig()
	c.Outbound = []TUNRule{{Action: TUNRuleCapture}}
	if err := c.Validate(); err == nil || !strings.Contains(err.Error(), "回环") {
		t.Errorf("config accepted an outbound capture rule: %v", err)
	}
	c.Exclude = []string{"2001:db8::1"}
	if err := c.Validate(); err == nil {
		t.Error("IPv6 exclusion accepted by an IPv4-only stack")
	}
}

func TestSetTUNCompilesRulesAndDiscoversEgress(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	c.Exclude = []string{"192.0.2.1", "192.0.2.0/24"}
	c.Inbound = []TUNRule{{Action: TUNRuleDirect, Ports: []string{"443"}}}
	c.Outbound = []TUNRule{{Action: TUNRuleBlock, Hosts: []string{"203.0.113.0/24"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	r := p.tunRules()
	if r == nil || !r.bind {
		t.Fatal("no compiled runtime snapshot")
	}
	if !r.egress.valid() {
		t.Skip("no physical interface on this machine")
	}
	if got := r.inbound.Match("198.18.0.1", net.ParseIP("198.18.0.1"), 443); got != TUNRuleDirect {
		t.Errorf("compiled inbound action = %q", got)
	}
	if got := r.outbound.Match("203.0.113.7", net.ParseIP("203.0.113.7"), 80); got != TUNRuleBlock {
		t.Errorf("compiled outbound action = %q", got)
	}
	if !tunExcluded(r.exclude, net.ParseIP("192.0.2.1")) {
		t.Error("explicit exclusion missing from the runtime snapshot")
	}
	if !tunExcluded(r.exclude, net.ParseIP("127.0.0.1")) {
		t.Error("the listener address was not auto-excluded")
	}
	st := p.Status()
	if st.TUNEgress != r.egress.Name || st.TUNInboundRules != 1 || st.TUNOutboundRules != 1 {
		t.Errorf("status does not expose the loop guard: %+v", st)
	}
	// A detached config copy must not let an editor mutate the compiled set.
	got := p.TUN()
	got.Inbound[0].Action = TUNRuleBlock
	if p.tunRules().inbound.Match("x", nil, 443) != TUNRuleDirect {
		t.Error("TUN() returned a shared rule slice")
	}
}

func TestSetUpstreamRefreshesSelfExclusions(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	if err := p.SetUpstream(UpstreamConfig{Enabled: true, URL: "http://192.0.2.53:3128"}); err != nil {
		t.Fatal(err)
	}
	r := p.tunRules()
	if r == nil || !tunExcluded(r.exclude, net.ParseIP("192.0.2.53")) {
		t.Fatalf("upstream endpoint missing from self exclusions: %+v", r)
	}
}

func TestOutboundBlockRuleStopsSelfDialsButNeverSelfEndpoints(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	c.Outbound = []TUNRule{{Action: TUNRuleBlock, Hosts: []string{"198.51.100.0/24"}, Ports: []string{"1-65535"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	if _, err := p.dialOutboundAddr("198.51.100.4:443", time.Second); err == nil ||
		!strings.Contains(err.Error(), "出站规则已阻止") {
		t.Errorf("blocked dial succeeded or failed for the wrong reason: %v", err)
	}
	// The auto-excluded listener address must stay reachable even under a
	// broad block rule: blocking our own endpoint would break the app.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	conn, err := p.dialOutboundAddr(ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatalf("self endpoint was blocked: %v", err)
	}
	conn.Close()
}

func TestOutboundControlLeavesLoopbackAlone(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer origin.Close()
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	// A real Transport request exercises DialContext -> outboundControl.
	req, _ := http.NewRequest(http.MethodGet, origin.URL, nil)
	resp, err := p.transport.RoundTrip(req)
	if err != nil {
		t.Fatalf("loopback dial was broken by the egress binding: %v", err)
	}
	resp.Body.Close()
}

func TestInboundRulesApplyToSYN(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	c.Inbound = []TUNRule{{Action: TUNRuleBlock, Ports: []string{"80"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	dev := newMemTUN()
	stack := newTUNStack(dev, 1500)
	stack.inbound = p.inboundAction
	defer stack.Close()
	go stack.readLoop()
	dev.toStack <- clientPacket(1000, 0, tcpSyn, nil)
	reply := readPacket(t, dev)
	if reply.flags&tcpRst == 0 {
		t.Fatalf("blocked SYN was not answered with RST: %+v", reply)
	}
	if stats := stack.stats.snapshot(); stats.Connections != 0 {
		t.Errorf("blocked SYN created a connection: %+v", stats)
	}

	// A "direct" rule still establishes the connection but marks it so the
	// accept loop relays bytes without decrypting or rewriting.
	c.Inbound = []TUNRule{{Action: TUNRuleDirect, Ports: []string{"80"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	dev2 := newMemTUN()
	stack2 := newTUNStack(dev2, 1500)
	stack2.inbound = p.inboundAction
	defer stack2.Close()
	go stack2.readLoop()
	conn, _ := tunHandshake(t, dev2, stack2)
	if !conn.(*tunConn).IsDirect() {
		t.Error("direct inbound rule did not mark the accepted connection")
	}

	// The default (no matching rule) keeps the full capture pipeline.
	c.Inbound = nil
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	dev3 := newMemTUN()
	stack3 := newTUNStack(dev3, 1500)
	stack3.inbound = p.inboundAction
	defer stack3.Close()
	go stack3.readLoop()
	conn3, _ := tunHandshake(t, dev3, stack3)
	if conn3.(*tunConn).IsDirect() {
		t.Error("default inbound action marked a captured connection as direct")
	}
}

func TestTUNExclusionCommandsAreSpecificAndReversible(t *testing.T) {
	c := DefaultTUNConfig()
	c.Exclude = []string{"192.0.2.1", "192.0.2.0/24"}
	e := tunEgress{Name: "en-test", Index: 4, IP: net.ParseIP("192.0.2.9"), Gateway: "192.0.2.1"}
	on := tunCommandsWithEgress(c, true, e)
	off := tunCommandsWithEgress(c, false, e)
	join := func(cmds [][]string) string {
		var b strings.Builder
		for _, cmd := range cmds {
			b.WriteString(strings.Join(cmd, " ") + "\n")
		}
		return b.String()
	}
	onText, offText := join(on), join(off)
	for _, want := range []string{"192.0.2.1", "192.0.2.0/24", "-host", "-net"} {
		if !strings.Contains(onText, want) {
			t.Errorf("enable commands missing %q:\n%s", want, onText)
		}
	}
	// With a known gateway the commands use "via gw"; without one they must
	// name the physical interface so they stay copy-pasteable.
	if !strings.Contains(onText, e.Gateway) && !strings.Contains(onText, e.Name) {
		t.Errorf("enable commands name neither the gateway nor the interface:\n%s", onText)
	}
	if !strings.Contains(offText, "delete") && !strings.Contains(offText, "del") {
		t.Errorf("disable commands do not remove the exclusion routes:\n%s", offText)
	}
	// Exclusion routes must be installed before the two /1 capture routes.
	idxExclude, idxCapture := strings.Index(onText, "192.0.2.0/24"), strings.Index(onText, "0.0.0.0/1")
	if idxExclude < 0 || idxCapture < 0 || idxExclude > idxCapture {
		t.Errorf("exclusion routes are not ahead of the capture routes:\n%s", onText)
	}
}

func TestTUNGuideDescribesLoopGuardAndRules(t *testing.T) {
	c := DefaultTUNConfig()
	c.Exclude = []string{"192.0.2.1"}
	c.Inbound = []TUNRule{{Action: TUNRuleDirect, Ports: []string{"443"}}}
	guide := TUNGuide(c)
	for _, want := range []string{"物理出口", "排除地址", "进站规则 1", "回环防护", "192.0.2.1"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide missing %q:\n%s", want, guide)
		}
	}
	if strings.Contains(guide, "务必为本程序自身发起的出站连接保留直连路由") {
		t.Error("guide still claims the operator must hand-fix the loop")
	}
}

func TestTUNConfigSetRoundTripsRules(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	c := DefaultTUNConfig()
	c.Enabled = true
	c.Exclude = []string{"192.0.2.1"}
	c.Inbound = []TUNRule{{Action: TUNRuleBlock, Hosts: []string{"*.example.com"}}}
	c.Outbound = []TUNRule{{Action: TUNRuleDirect, Ports: []string{"443"}}}
	if err := p.SetTUN(c); err != nil {
		t.Fatal(err)
	}
	snap := p.Config()
	if snap.TUN == nil || len(snap.TUN.Inbound) != 1 || len(snap.TUN.Outbound) != 1 || len(snap.TUN.Exclude) != 1 {
		t.Fatalf("config set lost TUN rules: %+v", snap.TUN)
	}
	other := NewProxy("127.0.0.1:0", NewStore())
	if err := other.ApplyConfig(snap); err != nil {
		t.Fatal(err)
	}
	if got := other.TUN(); len(got.Inbound) != 1 || got.Inbound[0].Hosts[0] != "*.example.com" {
		t.Errorf("import did not restore rules: %+v", got)
	}
}
