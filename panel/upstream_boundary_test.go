package panel

import (
	"strings"
	"testing"

	"proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
)

// The "代理设置" button is the GUI entry for the external proxy chain. Its
// editor must round-trip the live kernel state and reject bad settings without
// closing, exactly like the other kernel JSON editors.
func TestUpstreamEditorSetsChainAndStatus(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	clickButton(t, c, c.ex.upstreamBtn.ElementID())
	if c.kernelEditorMode != "upstream" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.kernelEditorHint(); got != upstreamHint {
		t.Errorf("editor hint = %q", got)
	}
	if !strings.Contains(c.ex.kernelEditor.Value(), `"enabled": false`) {
		t.Fatalf("editor did not prefill the live config: %s", c.ex.kernelEditor.Value())
	}
	c.ex.kernelEditor.SetValue(`{"enabled":true,"url":"http://10.0.0.8:8080","bypass":["*.local"]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	got := c.proxy.Upstream()
	if !got.Enabled || got.Kind() != "HTTP" || len(got.Bypass) != 1 {
		t.Fatalf("save did not reach the kernel: %+v", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "上游代理：HTTP") {
		t.Errorf("save feedback = %q", msg)
	}
	if !strings.Contains(c.ex.proxyStateText.Text(), "上游 HTTP") {
		t.Errorf("working-status row ignored the new chain: %q", c.ex.proxyStateText.Text())
	}
	c.updateStatus()
	if !strings.Contains(c.statusText.Text(), "上游 HTTP") {
		t.Errorf("bottom status line ignored the new chain: %q", c.statusText.Text())
	}
	// A bad scheme must not silently turn the proxy into DIRECT.
	clickButton(t, c, c.ex.upstreamBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"enabled":true,"url":"ftp://10.0.0.8:21"}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "upstream" || !c.proxy.Upstream().Enabled {
		t.Fatal("invalid upstream closed the editor or cleared the chain")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "未生效") {
		t.Errorf("invalid save feedback = %q", msg)
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
}

// A chain set from the CLI or a test must refresh the status row even though
// no Store notification fires. kernelStateSignature is that bridge.
func TestUpstreamStatusTracksOutOfBandChange(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.refresh()
	if !strings.Contains(c.ex.proxyStateText.Text(), "直连") {
		t.Fatalf("default status = %q", c.ex.proxyStateText.Text())
	}
	if err := c.proxy.SetUpstream(capture.UpstreamConfig{
		Enabled: true, URL: "http://127.0.0.1:1",
	}); err != nil {
		t.Fatal(err)
	}
	c.syncProxyState()
	if got := c.ex.proxyStateText.Text(); !strings.Contains(got, "上游 HTTP 未检测") {
		t.Errorf("status stale after out-of-band change: %q", got)
	}
	if err := c.proxy.ProbeUpstream(); err == nil {
		t.Fatal("closed upstream port reported reachable")
	}
	c.syncProxyState()
	if got := c.ex.proxyStateText.Text(); !strings.Contains(got, "不可达") {
		t.Errorf("status stale after probe: %q", got)
	}
	if err := c.proxy.SetUpstream(capture.UpstreamConfig{Enabled: false}); err != nil {
		t.Fatal(err)
	}
	c.syncProxyState()
	if got := c.ex.proxyStateText.Text(); !strings.Contains(got, "直连") {
		t.Errorf("status stale after disabling: %q", got)
	}
}

// Real Metal frame: the fifth action row and the new status line must both be
// inside the detail rectangle, not clipped or overlapping the plot/buttons.
func TestUpstreamRowRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	if err := proxy.SetUpstream(capture.UpstreamConfig{
		Enabled: true, URL: "socks5://10.0.0.8:1080", Bypass: []string{"*.local"},
	}); err != nil {
		t.Fatal(err)
	}
	store.Add(&capture.Record{Method: "GET", Host: "api.example.com", Path: "/x", Status: "200"})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	btn := env.tree.Get(c.ex.upstreamBtn.ElementID()).Layout().Bounds
	status := env.tree.Get(c.ex.proxyStateText.ElementID()).Layout().Bounds
	prev := env.tree.Get(c.ex.filterPresetBtn.ElementID()).Layout().Bounds
	plot := env.tree.Get(c.ex.plot.ElementID()).Layout().Bounds
	if btn.Width <= 0 || btn.Height <= 0 {
		t.Fatalf("代理设置 button has no real-frame bounds: %+v", btn)
	}
	if btn.X < prev.X+prev.Width {
		t.Errorf("代理设置 overlaps 筛选预设: %+v vs %+v", btn, prev)
	}
	if status.Width <= 0 || status.Height <= 0 {
		t.Fatalf("working-status row has no real-frame bounds: %+v", status)
	}
	if status.Y < btn.Y+btn.Height {
		t.Errorf("status row overlaps the button row: %+v vs %+v", status, btn)
	}
	if status.X+status.Width > plot.X+plot.Width {
		t.Errorf("status row overflows the detail column: %+v", status)
	}
	m := c.frame.metrics(float32(env.width), float32(env.height))
	if status.Y+status.Height > m.formY+m.formH {
		t.Errorf("status row extends past the inspector bottom: %+v vs %v",
			status, m.formY+m.formH)
	}
	if env.cfg.TextRenderer != nil {
		want := env.cfg.TextRenderer.MeasureText(c.ex.proxyStateText.Text(), c.ex.proxyStateText.FontSize())
		if want > status.Width/2 {
			t.Errorf("status row needs %.0fpx but only %.0fpx is usable: %q",
				want, status.Width/2, c.ex.proxyStateText.Text())
		}
		bottom := env.tree.Get(c.statusText.ElementID()).Layout().Bounds
		if want := env.cfg.TextRenderer.MeasureText(c.statusText.Text(), c.statusText.FontSize()); want > bottom.Width/2 {
			t.Errorf("bottom status needs %.0fpx but only %.0fpx is usable: %q",
				want, bottom.Width/2, c.statusText.Text())
		}
	}
	if !strings.Contains(c.ex.proxyStateText.Text(), "SOCKS5 未检测") {
		t.Errorf("status row = %q", c.ex.proxyStateText.Text())
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_upstream.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("stats frame looks blank: %d distinct colors", n)
	}
}
