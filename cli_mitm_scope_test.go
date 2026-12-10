package main

import (
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

// -mitm-hosts / -mitm-bypass are comma lists; wildcard entries must reach
// the kernel scope unchanged so CLI and GUI preset files behave the same.
func TestCLIMITMScopeFlagsCarryWildcards(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{
		MITM:       true,
		CADir:      t.TempDir(),
		MITMHosts:  "*.example.com, api.example.org",
		MITMBypass: "bank.*",
	}); err != nil {
		t.Fatal(err)
	}
	allow, bypass := p.MITMHosts()
	if len(allow) != 2 || allow[0] != "*.example.com" ||
		allow[1] != "api.example.org" {
		t.Fatalf("allow = %v", allow)
	}
	if len(bypass) != 1 || bypass[0] != "bank.*" {
		t.Fatalf("bypass = %v", bypass)
	}
	raw, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	src := string(raw)
	for _, name := range []string{"mitm-hosts", "mitm-bypass"} {
		if !strings.Contains(src, `flag.String("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
}
