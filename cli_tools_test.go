package main

import (
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

func TestConfigureProxyWiresNetworkTools(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{NoCaching: true, BlockCookies: true}); err != nil {
		t.Fatal(err)
	}
	if !p.NoCaching() || !p.BlockCookies() {
		t.Fatalf("tools = %v", p.Tools())
	}
	if got := strings.Join(p.Tools(), " · "); got != "无缓存 · 屏蔽 Cookie" {
		t.Errorf("tool labels = %q", got)
	}
}

func TestNetworkToolFlagsAreDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"no-caching", "block-cookies"} {
		if !strings.Contains(text, `flag.Bool("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"NoCaching:        *noCaching", "BlockCookies:     *blockCookies",
		"p.SetNoCaching(true)", "p.SetBlockCookies(true)", "proxy.Tools()",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}
