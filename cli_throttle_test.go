package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"proxyware/capture"
)

func TestConfigureProxyWiresThrottle(t *testing.T) {
	p := capture.NewProxy("127.0.0.1:0", capture.NewStore())
	if err := configureProxy(p, proxyOptions{ThrottlePreset: "3g"}); err != nil {
		t.Fatal(err)
	}
	want, err := capture.ParseThrottlePreset("3g")
	if err != nil {
		t.Fatal(err)
	}
	if p.Throttle() != want {
		t.Fatalf("preset = %+v, want %+v", p.Throttle(), want)
	}
	// Explicit values override the named preset for scripted diagnostics.
	if err := configureProxy(p, proxyOptions{
		ThrottlePreset: "56k", ThrottleLatency: time.Second, ThrottleRate: 80 * 1024,
	}); err != nil {
		t.Fatal(err)
	}
	if got := p.Throttle(); got.Latency != time.Second || got.BytesPerSecond != 80*1024 {
		t.Fatalf("overrides ignored: %+v", got)
	}
	for _, o := range []proxyOptions{
		{ThrottlePreset: "not-a-preset"},
		{ThrottlePreset: "off", ThrottleRate: 1},
		{ThrottlePreset: "off", ThrottleLatency: time.Hour},
	} {
		if err := configureProxy(p, o); err == nil {
			t.Errorf("accepted invalid option %+v", o)
		}
	}
}

func TestThrottleFlagsAreDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	for _, name := range []string{"throttle", "throttle-latency", "throttle-rate"} {
		if !strings.Contains(text, `("`+name+`"`) {
			t.Errorf("missing -%s", name)
		}
	}
	for _, want := range []string{
		"ThrottlePreset:   throttlePresetValue", "ThrottleRate:     *throttleRate",
		"capture.ParseThrottlePreset(name)", "p.SetThrottle(t)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}
