package main

import (
	"io"
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

func TestFilterPresetFlagIsDeclared(t *testing.T) {
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	text := string(src)
	if !strings.Contains(text, `flag.String("filter-preset"`) {
		t.Error("missing -filter-preset")
	}
	for _, want := range []string{
		"FilterPreset: *filterPreset", "proxy.FilterPreset(opts.FilterPreset)",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("CLI no longer routes %q", want)
		}
	}
}

func runCheckCaptured(t *testing.T, store *capture.Store, proxy *capture.Proxy, opts replayOptions) (int, string) {
	t.Helper()
	old := os.Stdout
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout = w
	code := runCheck(store, proxy, opts)
	_ = w.Close()
	os.Stdout = old
	out, _ := io.ReadAll(r)
	_ = r.Close()
	return code, string(out)
}

func TestFilterPresetFromConfigReachesCLIFilter(t *testing.T) {
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer proxy.Stop()
	if err := proxy.SetFilterPresets([]capture.FilterPreset{
		{Name: "错误请求", Query: "status:4"},
	}); err != nil {
		t.Fatal(err)
	}
	code, out := runCheckCaptured(t, store, proxy, replayOptions{FilterPreset: "错误请求"})
	if code != 0 {
		t.Fatalf("runCheck returned %d: %s", code, out)
	}
	if !strings.Contains(out, `筛选预设 "错误请求" → status:4`) ||
		!strings.Contains(out, `筛选 "status:4" 命中`) {
		t.Errorf("preset did not resolve into the structured filter:\n%s", out)
	}
	// The diagnostic goes to stderr; only the non-zero exit is part of the
	// scripted contract.
	if code, _ = runCheckCaptured(t, store, proxy, replayOptions{FilterPreset: "不存在"}); code == 0 {
		t.Error("unknown preset was accepted")
	}
}
