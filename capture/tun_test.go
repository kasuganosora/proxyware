package capture

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTUNConfigDefaultsValidateAndNormalise(t *testing.T) {
	d := DefaultTUNConfig()
	if err := d.Validate(); err != nil {
		t.Fatalf("platform defaults are invalid: %v", err)
	}
	if d.Gateway() != "198.18.0.1" || d.MTU != defaultTUNMTU {
		t.Errorf("defaults = %+v", d)
	}
	if len(d.Routes) != 2 || d.Routes[0] != "0.0.0.0/1" {
		t.Errorf("default routes = %v", d.Routes)
	}
	// A config set carrying only {"enabled":true} must still be usable.
	n := TUNConfig{Enabled: true}.Normalised()
	if err := n.Validate(); err != nil {
		t.Fatalf("normalised minimal config invalid: %v", err)
	}
	// DNS stays untouched by default: the stack cannot answer DNS queries.
	if n.Name != d.Name || n.Address != d.Address || n.MTU != d.MTU || len(n.DNS) != 0 {
		t.Errorf("normalised = %+v", n)
	}
	if n.Kind() != "TUN" || (TUNConfig{}).Kind() != "关闭" {
		t.Error("Kind labels drifted")
	}
}

func TestTUNConfigValidateRejectsBadInputs(t *testing.T) {
	d := DefaultTUNConfig()
	cases := []struct {
		name string
		mod  func(*TUNConfig)
	}{
		{"empty name", func(c *TUNConfig) { c.Name = "" }},
		{"bad name", func(c *TUNConfig) { c.Name = "tun/0;rm" }},
		{"low mtu", func(c *TUNConfig) { c.MTU = 100 }},
		{"high mtu", func(c *TUNConfig) { c.MTU = 70000 }},
		{"ipv6 address", func(c *TUNConfig) { c.Address = "2001:db8::1/64" }},
		{"bad address", func(c *TUNConfig) { c.Address = "198.18.0.1" }},
		{"bad dns", func(c *TUNConfig) { c.DNS = []string{"not-an-ip"} }},
		{"too much dns", func(c *TUNConfig) { c.DNS = []string{"1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5"} }},
		{"bad route", func(c *TUNConfig) { c.Routes = []string{"0.0.0.0"} }},
		{"too many routes", func(c *TUNConfig) {
			c.Routes = make([]string, maxTUNRoutes+1)
			for i := range c.Routes {
				c.Routes[i] = "10.0.0.0/8"
			}
		}},
	}
	for _, tc := range cases {
		c := d
		tc.mod(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s was accepted: %+v", tc.name, c)
		}
	}
}

func TestTUNCommandsAndGuideAreReadOnlyAndReversible(t *testing.T) {
	c := DefaultTUNConfig()
	on, off := tunCommands(c, true), tunCommands(c, false)
	if len(on) == 0 || len(off) == 0 {
		t.Skip("this platform has no command generator")
	}
	joined := ""
	for _, cmd := range on {
		joined += strings.Join(cmd, " ") + "\n"
	}
	if !strings.Contains(joined, c.Name) || !strings.Contains(joined, c.Gateway()) {
		t.Errorf("enable commands do not mention the device/address:\n%s", joined)
	}
	if !strings.Contains(joined, "sudo") {
		t.Error("privileged commands are not marked as privileged")
	}
	guide := TUNGuide(c)
	for _, want := range []string{"TUN 全局捕获", c.Name, c.Address, "开启", "关闭", "sudo"} {
		if !strings.Contains(guide, want) {
			t.Errorf("guide missing %q:\n%s", want, guide)
		}
	}
	if !TUNSupported() {
		if !strings.Contains(TUNGuide(c), "第三方") {
			t.Error("unsupported platform guide must explain the driver requirement")
		}
	}
}

func TestSetTUNIsDetachedAndDoesNotOpenADevice(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := DefaultTUNConfig()
	cfg.Enabled = true
	cfg.DNS = []string{"1.1.1.1"}
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	got := p.TUN()
	got.DNS[0] = "9.9.9.9"
	if p.TUN().DNS[0] != "1.1.1.1" {
		t.Error("TUN() returned a shared slice")
	}
	if st := p.TUNStatus(); st.Running || st.State != "未启动" || st.Error != "" {
		t.Errorf("SetTUN opened a device or set an error: %+v", st)
	}
	if err := p.SetTUN(TUNConfig{Name: "bad/name"}); err == nil {
		t.Error("invalid config was installed")
	}
	if p.TUN().Enabled != true {
		t.Error("a failed SetTUN changed the live config")
	}
	// No device was started, so stopping is a no-op and never touches the OS.
	if err := p.StopTUN(); err != nil {
		t.Fatal(err)
	}
}

func TestStartTUNRequiresAnEnabledConfig(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	if err := p.StartTUN(); err == nil || !strings.Contains(err.Error(), "未启用") {
		t.Errorf("StartTUN on a disabled config = %v", err)
	}
	if st := p.TUNStatus(); st.Running || st.State != "关闭" {
		t.Errorf("failed StartTUN left a running device: %+v", st)
	}
}

func TestStartTUNOnAnUnprivilegedProcessFailsLoudly(t *testing.T) {
	if tunHasPrivilege() {
		t.Skip("root would open a real device")
	}
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := DefaultTUNConfig()
	cfg.Enabled = true
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- p.StartTUN() }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "权限") {
			t.Errorf("StartTUN error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("StartTUN deadlocked while probing capabilities")
	}
	if st := p.TUNStatus(); st.Running || st.State != "异常" || st.Error == "" {
		t.Errorf("failed start did not record its cause: %+v", st)
	}
}

func TestStatusExposesTUNConfigAndRuntime(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := DefaultTUNConfig()
	cfg.Enabled = true
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	s := p.Status()
	if s.TUNState != "未启动" || s.TUN.Name != cfg.Name || s.TUN.Address != cfg.Address {
		t.Errorf("status = %+v", s)
	}
	if s.TUNStats != (TUNStats{}) {
		t.Errorf("idle counters = %+v", s.TUNStats)
	}
	if TUNStatusLabel(TUNRuntime{Running: true}) != "运行中" ||
		TUNStatusLabel(TUNRuntime{Error: "boom"}) != "异常" {
		t.Error("TUNStatusLabel does not prioritise errors")
	}
	// ProbeTUN is a capability check: it must never create a device.
	_ = p.ProbeTUN()
	if p.TUNStatus().Running {
		t.Error("ProbeTUN created a device")
	}
}

func TestTUNCapturedSessionsAreFilterable(t *testing.T) {
	recs := []Record{
		{ID: 1, Source: "tun", URL: "http://example.com/tun", Status: "200"},
		{ID: 2, Source: "proxy", URL: "http://example.com/p", Status: "200"},
		{ID: 3, Source: "tun", Tunnel: true, URL: "10.0.0.1:443", Status: "101"},
	}
	got := FilterRecords(recs, "is:tun")
	if len(got) != 2 || got[0].ID != 1 || got[1].ID != 3 {
		t.Errorf("is:tun = %+v", got)
	}
	if !ParseFilter("flag:tun").Match(&recs[0]) || ParseFilter("flag:tun").Match(&recs[1]) {
		t.Error("flag:tun did not separate global capture sessions")
	}
}

func TestConfigSetRoundTripsTUNWithoutClearingIt(t *testing.T) {
	p := NewProxy("127.0.0.1:0", NewStore())
	cfg := DefaultTUNConfig()
	cfg.Enabled = true
	cfg.MTU = 1400
	if err := p.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	snap := p.Config()
	if snap.TUN == nil || snap.TUN.MTU != 1400 || !snap.TUN.Enabled {
		t.Fatalf("TUN missing from config snapshot: %+v", snap.TUN)
	}
	// v1-style presets without a tun key must not disable the device config.
	legacy := ProxyConfig{Version: ConfigVersion}
	if err := p.ApplyConfig(legacy); err != nil {
		t.Fatal(err)
	}
	if !p.TUN().Enabled || p.TUN().MTU != 1400 {
		t.Errorf("a preset without tun cleared the TUN config: %+v", p.TUN())
	}
	path := filepath.Join(t.TempDir(), "preset.json")
	if err := p.ExportConfig(path); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"tun"`) || !strings.Contains(string(raw), `"mtu": 1400`) {
		t.Errorf("export lost the TUN config: %s", raw)
	}
	bad := p.Config()
	bad.TUN = &TUNConfig{Enabled: true, Name: "bad/name"}
	if err := p.ApplyConfig(bad); err == nil {
		t.Error("an invalid TUN preset was applied")
	}
	if !p.TUN().Enabled || p.TUN().MTU != 1400 {
		t.Errorf("invalid preset rolled back to %+v", p.TUN())
	}
	other := NewProxy("127.0.0.1:0", NewStore())
	if err := other.ImportConfig(path); err != nil {
		t.Fatal(err)
	}
	if !other.TUN().Enabled || other.TUN().MTU != 1400 {
		t.Errorf("import did not restore TUN: %+v", other.TUN())
	}
}
