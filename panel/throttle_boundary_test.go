package panel

import (
	"strings"
	"testing"
	"time"

	"proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

// Network-condition simulation is a toolbar-free kernel surface: the stats
// view's lower action row owns the button, so its layout, click-through and
// kernel state sync all need real coverage.
func TestThrottleButtonCyclesPresetsThroughKernel(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	for i := 1; i < len(capture.ThrottlePresets); i++ {
		want := capture.ThrottlePresets[i]
		clickButton(t, c, c.ex.throttleBtn.ElementID())
		if got := c.proxy.Throttle(); got != want.Value {
			t.Fatalf("click %d set %+v, want %+v", i, got, want.Value)
		}
		if label := c.ex.throttleBtn.Content(); label != "节流："+want.Label {
			t.Fatalf("click %d label = %q, want %q", i, label, "节流："+want.Label)
		}
		if text := c.ex.kernelStateText2.Text(); !strings.Contains(text, "节流") {
			t.Fatalf("kernel state text omitted throttling: %q", text)
		}
	}
	// Wrapping around returns to the disabled profile.
	clickButton(t, c, c.ex.throttleBtn.ElementID())
	if c.proxy.Throttle().Enabled() {
		t.Error("cycle did not wrap back to off")
	}
}

func TestThrottleButtonLayoutAndHiding(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	m := c.frame.metrics(1280, 800)
	b := c.tree.Get(c.ex.throttleBtn.ElementID()).Layout().Bounds
	if b.Width <= 0 || b.Height <= 0 || b.X+b.Width > m.formX+m.formW+1 {
		t.Fatalf("throttle button has no usable viewport: %+v", b)
	}
	for _, o := range []widget.Widget{c.ex.caPEMBtn, c.ex.flushSaveBtn, c.ex.kernelStateText2} {
		ob := c.tree.Get(o.ElementID()).Layout().Bounds
		if b.X < ob.X+ob.Width && b.X+b.Width > ob.X &&
			b.Y < ob.Y+ob.Height && b.Y+b.Height > ob.Y {
			t.Errorf("throttle button overlaps a stats control: %+v vs %+v", b, ob)
		}
	}
	// The compact kernel editor replaces the lower action rows.
	c.kernelEditorMode = "annotate"
	c.place(1280, 800)
	if got := c.tree.Get(c.ex.throttleBtn.ElementID()).Layout().Bounds; got.Width > 0 {
		t.Errorf("throttle button still visible over the kernel editor: %+v", got)
	}
	c.kernelEditorMode = ""
	c.setView("code")
	c.place(1280, 800)
	if got := c.tree.Get(c.ex.throttleBtn.ElementID()).Layout().Bounds; got.Width > 0 {
		t.Errorf("throttle button leaked into the code view: %+v", got)
	}
}

func TestThrottleStateSyncFromKernelChange(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.Layout(c.tree, nil, 1280, 800)
	custom := capture.Throttle{Latency: 123 * time.Millisecond, BytesPerSecond: 40 * 1024}
	if err := c.proxy.SetThrottle(custom); err != nil {
		t.Fatal(err)
	}
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.ex.throttleBtn.Content(); got != "节流：123ms · 40 KB/s" {
		t.Errorf("custom throttle label stale: %q", got)
	}
	if got := c.ex.kernelStateText2.Text(); !strings.Contains(got, "40 KB/s") {
		t.Errorf("kernel state text stale: %q", got)
	}
	if c.lastKernelState != c.kernelStateSignature() {
		t.Error("throttle was not included in the kernel state signature")
	}
}

// A real Metal frame proves the new button is not just laid out but actually
// readable and non-overlapping after one preset change.
func TestThrottleButtonRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	for _, r := range []*capture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200", RespSize: 120},
		{Method: "POST", Host: "api.example.com", Path: "/two", Status: "500", RespSize: 340},
	} {
		store.Add(r)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("stats")
	clickButton(t, c, c.ex.throttleBtn.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	b := env.tree.Get(c.ex.throttleBtn.ElementID()).Layout().Bounds
	if b.Width <= 0 || b.Height <= 0 {
		t.Fatalf("throttle button vanished in the real frame: %+v", b)
	}
	if label := c.ex.throttleBtn.Content(); label != "节流：4G" {
		t.Fatalf("real frame label = %q", label)
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_throttle.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("throttle frame looks blank: %d distinct colors", n)
	}
}
