package capture

import "testing"

// The allow/bypass lists are the SSL-proxying scope Proxyman calls
// "SSL Proxying Settings": plain entries keep their substring meaning,
// while wildcards let an operator express whole domains or prefixes.
func TestMITMScopeWildcards(t *testing.T) {
	cases := []struct {
		host    string
		pattern string
		want    bool
	}{
		// Legacy substrings must keep working for existing rule files.
		{"api.example.com", "example", true},
		{"api.other.com", "example", false},
		// Subdomain wildcard does not silently include the apex.
		{"api.example.com", "*.example.com", true},
		{"deep.api.example.com", "*.example.com", true},
		{"example.com", "*.example.com", false},
		{"notexample.com", "*.example.com", false},
		{"api.example.com", "api.*", true},
		{"api.example.com", "web.*", false},
		{"api.example.com", "*api*", true},
		{"cdn.example.com", "*api*", false},
		{"api.example.com", "api.*.com", true},
		{"api.example.net", "api.*.com", false},
		{"api.example.com", "", false},
		{"api.example.com", "*.nope.com", false},
	}
	for _, tc := range cases {
		if got := mitmHostMatches(tc.host, tc.pattern); got != tc.want {
			t.Errorf("mitmHostMatches(%q, %q) = %v, want %v",
				tc.host, tc.pattern, got, tc.want)
		}
	}
}

func TestMITMScopeThroughProxyDecision(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	p.SetMITMHosts([]string{"*.example.com"}, []string{"bank.example.com"})
	for _, tc := range []struct {
		authority string
		want      bool
	}{
		{"api.example.com:443", true},
		{"example.com:443", false},
		{"bank.example.com:443", false}, // bypass wins over the wildcard allow
		{"cdn.other.com:443", false},
	} {
		if got := p.shouldMITM(tc.authority); got != tc.want {
			t.Errorf("shouldMITM(%q) = %v, want %v", tc.authority, got, tc.want)
		}
	}
	p.SetMITMHosts(nil, []string{"bank.*"})
	if p.shouldMITM("bank.example.com:443") || !p.shouldMITM("api.example.com:443") {
		t.Error("wildcard bypass did not take effect")
	}
	p.DisableMITM()
	if p.shouldMITM("api.example.com:443") {
		t.Error("disabled MITM still intercepts")
	}
}

func TestMITMScopePatternsSurviveConfig(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := p.Config()
	cfg.MITMAllow = []string{"*.example.com"}
	cfg.MITMBypass = []string{"bank.*"}
	if err := p.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	allow, bypass := p.MITMHosts()
	if len(allow) != 1 || allow[0] != "*.example.com" ||
		len(bypass) != 1 || bypass[0] != "bank.*" {
		t.Fatalf("config lost the patterns: %v / %v", allow, bypass)
	}
	if !p.shouldMITM("api.example.com:443") || p.shouldMITM("bank.example.com:443") {
		t.Error("config patterns did not reach shouldMITM")
	}
}
