package panel

import (
	"os"
	"strings"
	"testing"
	"time"
)

// The stats view renders Proxy getters (MITMEnabled, CA().Fingerprint,
// MITMHosts, SpoolDir, Breakpoints.Timeout). None of them emit a store or
// breakpoint notification, so a refresh driven only by those channels leaves
// the state text stale after an out-of-band kernel change.
func TestKernelStateTextTracksGettersWithoutNotification(t *testing.T) {
	c, _, dir := kernelSettingsController(t)
	c.setView("stats")
	c.refresh()
	// Drain the store signal left by the fixture's Add() calls so the next
	// Layout() cannot refresh for an unrelated reason.
	c.Layout(c.tree, nil, 1280, 800)

	c.proxy.SetMITMHosts([]string{"a.example.com", "b.example.com"}, []string{"bank.example.com"})
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.ex.kernelStateText2.Text(); !strings.Contains(got, "允许 2 / 绕过 1") {
		t.Fatalf("MITM scope not projected: %q", got)
	}

	spool := dir + "/spool"
	if err := os.MkdirAll(spool, 0700); err != nil {
		t.Fatal(err)
	}
	if err := c.proxy.SetSpoolDir(spool); err != nil {
		t.Fatal(err)
	}
	c.proxy.Breakpoints.SetTimeout(9 * time.Second)
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.ex.kernelStateText.Text(); !strings.Contains(got, "9s") {
		t.Fatalf("breakpoint timeout not projected: %q", got)
	}
	if got := c.ex.kernelStateText2.Text(); !strings.Contains(got, shorten(spool, 24)) {
		t.Fatalf("spool dir not projected: %q", got)
	}

	// Enabling MITM changes both the CA fingerprint and the button label.
	// The signature path must work even when the stats view is not active.
	c.setView("text")
	if err := c.proxy.EnableMITM(c.caDir); err != nil {
		t.Fatal(err)
	}
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.ex.mitmBtn.Content(); got != "关闭解密" {
		t.Fatalf("button label stale outside stats view: %q", got)
	}
	if got := c.ex.kernelStateText.Text(); !strings.Contains(got, "已解密") ||
		!strings.Contains(got, c.proxy.CA().Fingerprint()[:12]) {
		t.Fatalf("CA fingerprint not projected: %q", got)
	}
}

// A steady kernel must not repaint the widgets on every frame.
func TestKernelStateSignatureIsStableWhileIdle(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.Layout(c.tree, nil, 1280, 800)
	key := c.lastKernelState
	for i := 0; i < 20; i++ {
		c.Layout(c.tree, nil, 1280, 800)
	}
	if c.lastKernelState != key {
		t.Fatal("kernel state signature changes while the kernel is idle")
	}
}
