package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

func TestConfigureProxySetsUpstreamChain(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{
		UpstreamURL:    "socks5://user:pass@10.0.0.7:1080",
		UpstreamBypass: "*.local, localhost",
	}); err != nil {
		t.Fatal(err)
	}
	got := p.Upstream()
	if !got.Enabled || got.Kind() != "SOCKS5" ||
		got.ShortURL() != "socks5://10.0.0.7:1080" {
		t.Fatalf("upstream = %+v / %s", got, got.ShortURL())
	}
	if strings.Join(got.Bypass, ",") != "*.local,localhost" {
		t.Errorf("bypass = %v", got.Bypass)
	}
	if err := configureProxy(p, proxyOptions{UpstreamURL: "ftp://host:21"}); err == nil {
		t.Error("invalid upstream scheme was accepted")
	}
	// An empty URL leaves the loaded chain alone (import-config wins).
	if err := configureProxy(p, proxyOptions{}); err != nil {
		t.Fatal(err)
	}
	if !p.Upstream().Enabled {
		t.Error("empty -upstream cleared an imported chain")
	}
}

func TestProxyStatusOutputReportsWorkingState(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if err := proxy.SetUpstream(capture.UpstreamConfig{
		Enabled: true, URL: "http://127.0.0.1:1", Bypass: []string{"*.local"},
	}); err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	printProxyStatus(proxy)
	w.Close()
	os.Stdout = old
	data, _ := io.ReadAll(r)
	r.Close()
	out := string(data)
	for _, want := range []string{"代理状态：监听中", "上游链路：HTTP", "不可达", "上游绕过：1", "PAC 服务"} {
		if !strings.Contains(out, want) {
			t.Errorf("status output missing %q:\n%s", want, out)
		}
	}
}

func TestShowProxyStatusFlagReachesRunCheck(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"upstream"`, `"upstream-bypass"`, `"proxy-status"`,
		"ShowProxyStatus: *proxyStatus", "printProxyStatus(proxy)"} {
		if !strings.Contains(string(src), want) {
			t.Errorf("CLI wiring missing %q", want)
		}
	}
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	code, out := runCheckCaptured(t, store, proxy, replayOptions{ShowProxyStatus: true})
	if code != 0 {
		t.Fatalf("runCheck = %d: %s", code, out)
	}
	if !strings.Contains(out, "代理状态：监听中") || !strings.Contains(out, "上游链路：直连") {
		t.Errorf("-proxy-status did not print the working state: %s", out)
	}
}
