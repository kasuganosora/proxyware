package main

import (
	"context"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyware/capture"
)

func TestTUNFlagsConfigureTheKernelWithoutStartingADevice(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{
		TUN: true, TUNName: "tun-test", TUNAddress: "198.18.7.1/24",
		TUNMTU: 1400, TUNRoutes: "10.0.0.0/8, 192.0.2.0/24", TUNDNS: "198.18.7.1",
	}); err != nil {
		t.Fatal(err)
	}
	cfg := p.TUN()
	if !cfg.Enabled || cfg.Name != "tun-test" || cfg.Address != "198.18.7.1/24" ||
		cfg.MTU != 1400 || cfg.Gateway() != "198.18.7.1" {
		t.Fatalf("TUN config = %+v", cfg)
	}
	if strings.Join(cfg.Routes, ",") != "10.0.0.0/8,192.0.2.0/24" {
		t.Errorf("routes = %v", cfg.Routes)
	}
	if rt := p.TUNStatus(); rt.Running || rt.State != "未启动" {
		t.Errorf("configureProxy opened a device: %+v", rt)
	}
	// A capability check is read-only, and StopTUN on an unstarted device is
	// a no-op: CLI wiring must never touch the routing table on its own.
	if capture.TUNSupported() {
		_ = p.ProbeTUN()
	}
	if err := p.StopTUN(); err != nil {
		t.Fatal(err)
	}
	// StartTUN refuses a disabled config before any device is opened. This
	// exercises the CLI's explicit start path without touching the OS.
	idle := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := idle.StartTUN(); err == nil {
		t.Error("StartTUN opened a device for a disabled config")
	}
	// Explicit overrides keep an already enabled config enabled.
	if err := configureProxy(p, proxyOptions{TUNDNS: "1.1.1.1"}); err != nil {
		t.Fatal(err)
	}
	if !p.TUN().Enabled || p.TUN().DNS[0] != "1.1.1.1" {
		t.Errorf("override disabled the chain: %+v", p.TUN())
	}
}

func TestTUNConfigFromFlagsAndDefaultsAgree(t *testing.T) {
	base := capture.DefaultTUNConfig()
	if err := base.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg, err := tunConfigFromFlags(base, true, tunFlagSet{})
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Enabled || cfg.Name != base.Name || cfg.MTU != base.MTU {
		t.Errorf("defaults drifted: %+v", cfg)
	}
	custom, err := tunConfigFromFlags(base, false, tunFlagSet{
		Name: "tunX", Address: "10.9.0.1/24", MTU: 1200,
		Routes: "10.0.0.0/8", DNS: "1.1.1.1", Exclude: "192.0.2.1, 192.0.2.0/24",
		Inbound: `[{"action":"block","hosts":["192.0.2.0/24"],"ports":["443"]}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := custom.Validate(); err != nil {
		t.Fatal(err)
	}
	if len(custom.Exclude) != 2 || len(custom.Inbound) != 1 || custom.Inbound[0].Action != "block" {
		t.Errorf("exclude / inbound flags not parsed: %+v", custom)
	}
	if custom.Enabled || custom.MTU != 1200 || custom.Gateway() != "10.9.0.1" {
		t.Errorf("custom = %+v", custom)
	}
	var exported capture.TUNConfig = custom
	if exported.Kind() != "关闭" {
		t.Errorf("disabled config kind = %s", exported.Kind())
	}
	// The same function feeds the printed guide and configureProxy, so both
	// see identical commands for identical flags.
	if capture.TUNSupported() {
		guide := capture.TUNGuide(custom)
		if !strings.Contains(guide, "tunX") || !strings.Contains(guide, "10.9.0.1") {
			t.Errorf("guide does not describe the flag config:\n%s", guide)
		}
	}
}

func TestTUNRuleFlagsReachTheKernelAndRejectSelfLoop(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	err := configureProxy(p, proxyOptions{
		TUN: true, TUNExclude: "192.0.2.1, 192.0.2.0/24",
		TUNInbound:  `[{"action":"block","ports":["80"]}]`,
		TUNOutbound: `[{"action":"direct","hosts":["*.example.com"]},{"action":"block"}]`,
	})
	if err != nil {
		t.Fatal(err)
	}
	cfg := p.TUN()
	if len(cfg.Exclude) != 2 || len(cfg.Inbound) != 1 || len(cfg.Outbound) != 2 {
		t.Fatalf("rule/exclusion flags did not reach the kernel: %+v", cfg)
	}
	if st := p.Status(); st.TUNInboundRules != 1 || st.TUNOutboundRules != 2 {
		t.Errorf("status ignores the rule counts: %+v", st)
	}
	// An outbound "capture" rule would route our own dials back into the
	// device; the kernel must reject it before installing anything.
	bad := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(bad, proxyOptions{
		TUN: true, TUNOutbound: `[{"action":"capture"}]`,
	}); err == nil || !strings.Contains(err.Error(), "回环") {
		t.Errorf("outbound capture rule was accepted: %v", err)
	}
	if bad.TUN().Enabled {
		t.Error("a rejected rule set still enabled TUN")
	}
}

// A single override flag must not discard the rules/exclusions/interface of
// an imported (possibly disabled) config set.
func TestTUNFlagsKeepImportedDisabledRules(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	base := capture.DefaultTUNConfig()
	base.Exclude = []string{"192.0.2.1"}
	base.Interface = ""
	base.Inbound = []capture.TUNRule{{Action: capture.TUNRuleBlock, Ports: []string{"80"}}}
	base.Outbound = []capture.TUNRule{{Action: capture.TUNRuleDirect, Hosts: []string{"*.example.com"}}}
	if err := p.SetTUN(base); err != nil {
		t.Fatal(err)
	}
	if err := configureProxy(p, proxyOptions{TUNExclude: "192.0.2.2"}); err != nil {
		t.Fatal(err)
	}
	got := p.TUN()
	if len(got.Inbound) != 1 || len(got.Outbound) != 1 {
		t.Errorf("override dropped imported rules: %+v", got)
	}
	if len(got.Exclude) != 1 || got.Exclude[0] != "192.0.2.2" {
		t.Errorf("override did not replace exclusions: %+v", got.Exclude)
	}
	if got.Name != base.Name || got.MTU != base.MTU {
		t.Errorf("override lost platform defaults: %+v", got)
	}
}

func TestTUNGuideFlagPrintsAutomaticSelfEndpoints(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "proxyware-tun-self-guide")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guide binary: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-tun-guide",
		"-addr", "198.51.100.77:8888", "-upstream", "http://203.0.113.53:3128",
		"-tun-exclude", "192.0.2.1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-tun-guide with self endpoints failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{"198.51.100.77", "203.0.113.53", "自动识别的本机端点"} {
		if !strings.Contains(text, want) {
			t.Errorf("guide output missing %q:\n%s", want, text)
		}
	}
}

func TestTUNGuideFlagReportsRuleFlags(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "proxyware-tun-rules-guide")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guide binary: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-tun-guide", "-addr", "127.0.0.1:0",
		"-tun-exclude", "192.0.2.1", "-tun-inbound", `[{"action":"direct","ports":["443"]}]`)
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-tun-guide with rule flags failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{"192.0.2.1", "进站规则 1", "回环防护", "规则动作"} {
		if !strings.Contains(text, want) {
			t.Errorf("guide output missing %q:\n%s", want, text)
		}
	}
}

func TestTUNGuideFlagExitsWithoutGUI(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "proxyware-tun-guide")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build guide binary: %v\n%s", err, out)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "-tun-guide", "-addr", "127.0.0.1:0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("-tun-guide failed: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{"TUN 全局捕获", "开启", "关闭"} {
		if !strings.Contains(text, want) {
			t.Errorf("guide output missing %q:\n%s", want, text)
		}
	}
}

func TestProxyStatusOutputReportsTUNStateAndCounters(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	cfg := capture.DefaultTUNConfig()
	cfg.Enabled = true
	cfg.Exclude = []string{"192.0.2.1"}
	cfg.Inbound = []capture.TUNRule{{Action: capture.TUNRuleDirect, Ports: []string{"443"}}}
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	printProxyStatus(p)
	_ = w.Close()
	os.Stdout = old
	out, readErr := io.ReadAll(r)
	_ = r.Close()
	if readErr != nil {
		t.Fatal(readErr)
	}
	text := string(out)
	for _, want := range []string{"TUN 模式", "TUN 计数", "收 0 包", "连接 0", cfg.Address,
		"TUN 出站防护", "进站规则 1", "TUN 规则命中"} {
		if !strings.Contains(text, want) {
			t.Errorf("status output missing %q:\n%s", want, text)
		}
	}
	rt := p.TUNStatus()
	if capture.TUNStatusLabel(rt) != "未启动" {
		t.Errorf("status label = %s", capture.TUNStatusLabel(rt))
	}
	st := p.Status()
	if st.TUNState != "未启动" || st.TUN.MTU != cfg.MTU {
		t.Errorf("aggregated status = %+v", st)
	}
}
