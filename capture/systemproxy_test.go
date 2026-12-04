package capture

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestSystemProxyConfigFromAddr(t *testing.T) {
	for _, tc := range []struct {
		addr, host string
		port       int
	}{
		{"127.0.0.1:8888", "127.0.0.1", 8888},
		{":8888", "127.0.0.1", 8888},
		{"0.0.0.0:9000", "127.0.0.1", 9000},
	} {
		c, err := SystemProxyConfigFromAddr(tc.addr)
		if err != nil {
			t.Fatalf("%s: %v", tc.addr, err)
		}
		if c.Host != tc.host || c.Port != tc.port {
			t.Errorf("%s -> %s:%d", tc.addr, c.Host, c.Port)
		}
		if !strings.Contains(c.PACURL, ":") {
			t.Errorf("PAC URL missing: %q", c.PACURL)
		}
	}
	if _, err := SystemProxyConfigFromAddr("not-an-address"); err == nil {
		t.Error("invalid listen address was accepted")
	}
	if _, err := SystemProxyConfigFromAddr("127.0.0.1:99999"); err == nil {
		t.Error("out-of-range port was accepted")
	}
}

func TestPACScriptAndEndpoint(t *testing.T) {
	c, err := SystemProxyConfigFromAddr("127.0.0.1:8888")
	if err != nil {
		t.Fatal(err)
	}
	script := c.PACScript()
	for _, want := range []string{"FindProxyForURL", "DIRECT", "PROXY 127.0.0.1:8888"} {
		if !strings.Contains(script, want) {
			t.Errorf("PAC missing %q: %s", want, script)
		}
	}

	p, _ := newLoopbackProxy(t)
	cfg, _ := SystemProxyConfigFromAddr(p.ListenAddr())
	p.EnablePAC(cfg)
	if _, ok := p.PACConfig(); !ok {
		t.Fatal("PAC config was not stored")
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}}
	resp, err := client.Get("http://" + p.ListenAddr() + "/proxy.pac")
	if err != nil {
		t.Fatalf("fetch PAC endpoint: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "proxy-autoconfig") {
		t.Errorf("PAC content type = %q", ct)
	}
	if !strings.Contains(string(body), "FindProxyForURL") {
		t.Errorf("PAC endpoint returned %q", body)
	}
}

func TestSystemProxyGuideIsReadOnly(t *testing.T) {
	c, _ := SystemProxyConfigFromAddr("127.0.0.1:8888")
	guide := SystemProxyGuide(c)
	if !strings.Contains(guide, "127.0.0.1:8888") || !strings.Contains(guide, "proxy.pac") {
		t.Errorf("guide missing proxy details: %s", guide)
	}
	if !strings.Contains(guide, "关闭") {
		t.Errorf("guide missing restore commands: %s", guide)
	}
	// The guide must never execute anything; it is pure text. The platform
	// commands are covered by command generation below.
	cmds := systemProxyCommands(c, true)
	if len(cmds) == 0 && SystemProxySupported() {
		t.Error("supported platform produced no enable commands")
	}
	off := systemProxyCommands(c, false)
	if len(off) == 0 && SystemProxySupported() {
		t.Error("supported platform produced no disable commands")
	}
}
