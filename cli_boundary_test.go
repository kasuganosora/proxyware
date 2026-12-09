package main

import (
	"os"
	"strings"
	"testing"

	"proxyware/capture"
)

// System proxy actions change OS network settings and must never be executed
// from a test. Referencing them as values still proves the exported kernel
// capability exists, while the static flag check proves the CLI gates it.
func TestSystemProxyActionsAreExplicitlyGated(t *testing.T) {
	apply := capture.ApplySystemProxy
	restore := capture.RestoreSystemProxy
	if apply == nil || restore == nil {
		t.Fatal("system proxy kernel actions are unavailable")
	}
	src, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"apply-system-proxy", "restore-system-proxy", "system-proxy-guide",
	} {
		if !strings.Contains(string(src), name) {
			t.Errorf("CLI flag %q is not declared", name)
		}
	}
	if !strings.Contains(string(src), "capture.ApplySystemProxy(sysCfg)") ||
		!strings.Contains(string(src), "capture.RestoreSystemProxy()") {
		t.Error("CLI no longer routes the explicit flags into the kernel")
	}
}

// DisableMITM is the inverse of the runtime GUI toggle; -mitm at startup and
// a GUI shutdown must leave the same kernel state.
func TestDisableMITMRestoresTunnelMode(t *testing.T) {
	store := capture.NewStore()
	p := capture.NewProxy("127.0.0.1:0", store)
	if err := p.EnableMITM(t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if !p.MITMEnabled() {
		t.Fatal("EnableMITM did not enable decryption")
	}
	p.DisableMITM()
	if p.MITMEnabled() {
		t.Fatal("DisableMITM left decryption enabled")
	}
}
