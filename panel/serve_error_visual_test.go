package panel

import (
	"errors"
	"testing"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	localcapture "proxyware/capture"
)

// A disconnected proxy changes both the toolbar label and the status line.
// Layout assertions cannot catch a label that is clipped at 2x DPI, so this
// renders a real Metal frame of the error state as well.
func TestWindowServeFailureFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()

	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.serveErrorFn = func() error {
		return errors.New("accept tcp: use of closed network connection")
	}
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	if c.toggleBtn.Content() != "重新启动" {
		t.Fatalf("toggle button = %q", c.toggleBtn.Content())
	}
	b := env.tree.Get(c.stateText.ElementID()).Layout().Bounds
	need := env.cfg.TextRenderer.MeasureText(c.stateText.Text(), c.stateText.FontSize())
	if b.Width <= 0 {
		t.Fatalf("state text has empty bounds: %+v", b)
	}
	if need > b.Width {
		t.Errorf("disconnected label needs %.0fpx but only %.0fpx is available: %q",
			need, b.Width, c.stateText.Text())
	}
	tb := env.tree.Get(c.toggleBtn.ElementID()).Layout().Bounds
	if tb.Width <= 0 || tb.Height <= 0 {
		t.Errorf("restart button has empty bounds: %+v", tb)
	}
	if b.X < 176 || b.X+b.Width > tb.X {
		t.Errorf("state text %.0f..%.0f overlaps the restart button at %.0f",
			b.X, b.X+b.Width, tb.X)
	}

	env.renderFrames(root, 3)
	img, err := imagecapture.Screenshot(env.backend)
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_disconnected.png"); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("disconnected frame saved: /tmp/proxyware_disconnected.png (%dx%d)",
		img.Bounds().Dx(), img.Bounds().Dy())
	if n := distinctColors(img); n < 20 {
		t.Errorf("disconnected frame looks blank: %d distinct colors", n)
	}
}
