package panel

import (
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func l2Controller(t *testing.T) (*Controller, *core.Tree, widget.Widget) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	return c, tree, root
}

func addL2Records(c *Controller) {
	for _, r := range []*localcapture.Record{
		{ID: 1, Method: "GET", Host: "api.example.com", Path: "/fast", Status: "200",
			Duration: 8 * time.Millisecond, RespSize: 200},
		{ID: 2, Method: "GET", Host: "api.example.com", Path: "/slow", Status: "200",
			Duration: 420 * time.Millisecond, RespSize: 4 * 1024},
		{ID: 3, Method: "POST", Host: "cdn.example.com", Path: "/large", Status: "404",
			Duration: 1200 * time.Millisecond, RespSize: 2 * 1024 * 1024},
		{ID: 4, Method: "GET", Host: "img.example.com", Path: "/small", Status: "200",
			Duration: 60 * time.Millisecond, RespSize: 512},
	} {
		c.store.Add(r)
	}
	c.refresh()
}

func visibleIDs(c *Controller) []int {
	out := make([]int, 0, len(c.visible))
	for _, idx := range c.visible {
		out = append(out, c.records[idx].ID)
	}
	return out
}

func TestL2WidgetsComeFromDeclarativeTags(t *testing.T) {
	c, _, _ := l2Controller(t)
	if c.frame.desc == nil || c.frame.durRange == nil || c.frame.sizeRange == nil {
		t.Fatal("frame skeleton is missing a declarative L2 widget")
	}
	if got := c.frame.desc.Columns(); got != 2 {
		t.Errorf("columns = %d, want 2 from frameHTML (three clipped the host value)", got)
	}
	if !c.frame.desc.Bordered() || c.frame.desc.Title() == "" {
		t.Errorf("descriptions attributes lost: bordered=%v title=%q",
			c.frame.desc.Bordered(), c.frame.desc.Title())
	}
	if c.frame.durRange.Low() != 0 || c.frame.durRange.High() != 1000 {
		t.Errorf("duration bounds = (%v,%v), want (0,1000)", c.frame.durRange.Low(), c.frame.durRange.High())
	}
	if c.frame.sizeRange.Low() != 0 || c.frame.sizeRange.High() != 512 {
		t.Errorf("size bounds = (%v,%v), want (0,512)", c.frame.sizeRange.Low(), c.frame.sizeRange.High())
	}
	if n := len(c.FrameWarnings()); n != 0 {
		t.Errorf("frameHTML produced %d parse warnings: %+v", n, c.FrameWarnings())
	}
}

func TestDescriptionsTracksSelectedRecord(t *testing.T) {
	c, _, _ := l2Controller(t)
	addL2Records(c)
	c.updateDetail()

	items := c.frame.desc.Items()
	if len(items) != 6 {
		t.Fatalf("descriptions has %d items, want 6: %+v", len(items), items)
	}
	joined := ""
	for _, it := range items {
		joined += it.Label + "=" + it.Value + ";"
	}
	for _, want := range []string{"会话=", "方法=", "状态=", "主机=", "耗时=", "大小="} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing %q in %q", want, joined)
		}
	}
	if got := c.frame.desc.Items()[0].Value; got == "" {
		t.Error("session value is empty")
	}

	// Switching the selection must rebuild the panel rather than leave the
	// previous record's key/value pairs on screen.
	before := c.frame.desc.Items()[4].Value
	c.selected = c.indexOfID(3)
	c.updateDetail()
	if after := c.frame.desc.Items()[4].Value; after == before {
		t.Errorf("duration did not follow the new selection: %q -> %q", before, after)
	}

	// Aggregate views and an empty selection clear the panel entirely.
	c.setView("stats")
	if n := len(c.frame.desc.Items()); n != 0 {
		t.Errorf("aggregate view kept %d items", n)
	}
	c.setView("text")
	c.selected = -1
	c.updateDetail()
	if n := len(c.frame.desc.Items()); n != 0 {
		t.Errorf("empty selection kept %d items", n)
	}
}

func TestDescriptionsSitsBelowInfoHeader(t *testing.T) {
	c, tree, root := l2Controller(t)
	addL2Records(c)
	c.Layout(tree, root, 1280, 800)
	c.updateDetail()

	desc := c.frame.desc.Bounds()
	meta := c.metaText.Bounds()
	metrics := c.metricsText.Bounds()
	body := c.textView.Bounds()
	if desc.Height != descPanelH {
		t.Errorf("descriptions height = %.0f, want %.0f", desc.Height, descPanelH)
	}
	if desc.Y <= metrics.Y+metrics.Height || desc.Y <= meta.Y+meta.Height {
		t.Errorf("descriptions at y=%.0f overlaps the info header (meta %.0f, metrics %.0f)",
			desc.Y, meta.Y, metrics.Y)
	}
	if desc.Y < body.Y+body.Height {
		t.Errorf("descriptions at y=%.0f overlaps the body ending at %.0f", desc.Y, body.Y+body.Height)
	}
	if desc.Y+desc.Height > 800-statusH {
		t.Errorf("descriptions bottom %.0f reaches into the status bar", desc.Y+desc.Height)
	}
	// Proxyman's two-pane inspector is shorter than the old single column;
	// the Response body still needs a usable viewport after the tab row,
	// the info lines, the find bar and the summary panel.
	if body.Height < 80 {
		t.Errorf("body shrank too much: %.0f", body.Height)
	}
	if !c.descVisible() {
		t.Error("descVisible should be true for a selected session in Text view")
	}
}

func TestRangeSlidersNarrowVisibleRows(t *testing.T) {
	c, _, _ := l2Controller(t)
	addL2Records(c)
	if got := visibleIDs(c); len(got) != 4 {
		t.Fatalf("default sliders hid rows: %v", got)
	}
	if c.rangeFilterActive() {
		t.Error("default slider positions must be inert")
	}

	// Duration 0-500ms excludes the 1200ms record.
	c.frame.durRange.SetRange(0, 500)
	c.refresh()
	if got := visibleIDs(c); len(got) != 3 {
		t.Errorf("duration 0-500ms left %v, want 3 rows", got)
	}
	if !c.rangeFilterActive() || !strings.Contains(c.statusText.Text(), "范围") {
		t.Errorf("status line did not mark the active range: %q", c.statusText.Text())
	}

	// The search box and the sliders are AND'ed, not OR'ed or overwritten.
	c.query = "host:cdn"
	c.refresh()
	if got := visibleIDs(c); len(got) != 0 {
		t.Errorf("cdn record is slower than 500ms, want 0 rows, got %v", got)
	}
	c.query = ""
	c.frame.durRange.SetRange(0, 1000)
	c.frame.sizeRange.SetRange(1, 100) // 1KiB .. 100KiB
	c.refresh()
	if got := visibleIDs(c); len(got) != 1 || got[0] != 2 {
		t.Errorf("size 1-100KiB left %v, want [2]", got)
	}
}

func TestRangeSliderOnChangeReachesController(t *testing.T) {
	c, tree, root := l2Controller(t)
	addL2Records(c)
	c.Layout(tree, root, 1280, 800)

	r := c.frame.durRange
	b := r.Bounds()
	if b.IsEmpty() {
		t.Fatal("duration slider has no bounds after Layout")
	}
	// Walk the library's real event chain: MouseDown picks the nearer thumb,
	// MouseMove sets it and fires OnChange, MouseUp ends the drag. The row
	// list must update without the test calling refresh by hand: that is what
	// proves wireRanges() is connected, not just that currentFilter() reads
	// the widget state.
	before := len(visibleIDs(c))
	d := core.NewDispatcher(tree)
	id := r.ElementID()
	ev := func(typ event.Type, frac float32) *event.Event {
		return &event.Event{Type: typ, Button: event.MouseButtonLeft,
			GlobalX: b.X + b.Width*frac, GlobalY: b.Y + b.Height/2}
	}
	// Press near the low thumb (0ms) so MouseDown picks dragging=1; dragging
	// it to 30% then raises the lower bound to 300ms.
	d.Dispatch(id, ev(event.MouseDown, 0.1))
	d.Dispatch(id, ev(event.MouseMove, 0.3))
	d.Dispatch(id, ev(event.MouseUp, 0.3))
	if r.Low() == 0 {
		t.Fatal("drag did not move the low thumb; the OnChange wiring is untestable")
	}
	if got := c.currentFilter().MinDuration; got <= 0 {
		t.Errorf("controller filter ignored the dragged low bound: %v", got)
	}
	if after := len(visibleIDs(c)); after >= before {
		t.Errorf("drag did not refresh the visible rows: %d -> %d", before, after)
	}
	c.Layout(tree, root, 1280, 800)
	if !strings.Contains(c.ex.durationLabel.Text(), "ms") {
		t.Errorf("duration label did not follow the drag: %q", c.ex.durationLabel.Text())
	}
}

func TestRangeToolbarGeometry(t *testing.T) {
	c, tree, root := l2Controller(t)
	c.Layout(tree, root, 1280, 800)

	hint := c.hintText.Bounds()
	replay := c.replayBtn.Bounds()
	label1 := c.ex.durationLabel.Bounds()
	track1 := c.frame.durRange.Bounds()
	label2 := c.ex.sizeLabel.Bounds()
	track2 := c.frame.sizeRange.Bounds()
	if hint.Width < 120 {
		t.Errorf("hint text was squeezed to %.0f", hint.Width)
	}
	for name, b := range map[string]struct{ x, y, w, h float32 }{
		"duration label": {label1.X, label1.Y, label1.Width, label1.Height},
		"duration track": {track1.X, track1.Y, track1.Width, track1.Height},
		"size label":     {label2.X, label2.Y, label2.Width, label2.Height},
		"size track":     {track2.X, track2.Y, track2.Width, track2.Height},
	} {
		if b.y < toolbarRow || b.y+b.h > toolbarH {
			t.Errorf("%s y=%.0f h=%.0f escapes the toolbar row", name, b.y, b.h)
		}
		if b.x < 248 {
			t.Errorf("%s x=%.0f overlaps the quick filters", name, b.x)
		}
		if b.x+b.w > replay.X {
			t.Errorf("%s right edge %.0f overlaps replay button at %.0f", name, b.x+b.w, replay.X)
		}
	}
	if hint.X+hint.Width > label1.X {
		t.Errorf("hint right edge %.0f overlaps duration label at %.0f", hint.X+hint.Width, label1.X)
	}
}

// TestWindowRangeFilterFrame is the real-GUI counterpart of the headless
// slider tests: it renders a frame with an active numeric window so the
// changed labels, shortened row list and status marker can be inspected.
func TestWindowRangeFilterFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()

	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer proxy.Stop()
	if err := proxy.SelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}

	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	total := len(c.visible)
	// SelfTest traffic includes a deliberately slow route and a body larger
	// than 10 KiB, so both windows must actually remove rows.
	c.frame.durRange.SetRange(0, 20)
	c.frame.sizeRange.SetRange(0, 10)
	c.refresh()
	if len(c.visible) >= total {
		t.Fatalf("active range did not narrow the list: %d -> %d", total, len(c.visible))
	}
	if !strings.Contains(c.statusText.Text(), "范围") {
		t.Errorf("status line lacks the range marker: %q", c.statusText.Text())
	}
	c.Layout(env.tree, root, 1280, 800)
	env.renderFrames(root, 3)

	img, err := env.screenshot()
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	const path = "/tmp/proxyware_range.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("range frame looks blank: %d distinct colors", n)
	}
	t.Logf("range frame saved: %s", path)
}

// A filtered list can select a CONNECT tunnel, whose SchemeLabel used to
// push the single 12px metrics row past the right edge of the detail pane.
func TestTunnelMetricsHeaderFitsRealFrame(t *testing.T) {
	c, _, _ := l2Controller(t)
	c.store.Add(&localcapture.Record{
		ID: 1, Method: "CONNECT", Host: "127.0.0.1:57692", Status: "200",
		Tunnel: true, Scheme: "https", Duration: 6 * time.Millisecond,
		RespSize: 2400,
	})
	c.refresh()
	c.selected = 0
	c.updateDetail()
	text := c.metricsText.Text()
	if strings.Contains(text, "HTTPS/CONNECT") {
		t.Errorf("metrics row still carries the long tunnel label: %q", text)
	}
	if !strings.Contains(text, "CONNECT") {
		t.Errorf("tunnel method missing from metrics row: %q", text)
	}
	// 60 runes is the measured right edge of the detail pane on the 2x
	// framebuffer: the shortened row ends exactly at the border, while the
	// old "HTTPS/CONNECT" spelling (66 runes) was clipped.
	if n := len([]rune(text)); n > 60 {
		t.Errorf("metrics row has %d runes, too long for one 12px row: %q", n, text)
	}
}
