package panel

import (
	"strings"
	"testing"
	"time"

	"proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func waterfallRecords() []*capture.Record {
	return []*capture.Record{
		{
			ID: 1, Method: "GET", Host: "api.example.com", Path: "/fast", Status: "200",
			Duration: 12 * time.Millisecond,
			Timing:   &capture.Timing{DNS: 1, Connect: 2, Send: 1, Wait: 6, Receive: 2},
		},
		{
			ID: 2, Method: "POST", Host: "api.example.com", Path: "/slow", Status: "200",
			Duration: 130 * time.Millisecond,
			Timing:   &capture.Timing{DNS: 3, Connect: 5, TLS: 20, Send: 2, Wait: 90, Receive: 10},
		},
		{ID: 3, Method: "CONNECT", Host: "tunnel.example.com", Tunnel: true,
			Status: "TUNNEL", Duration: 45 * time.Millisecond},
	}
}

// The bar must be exactly waterfallBarWidth glyphs regardless of how the
// phases round, and its coloured runs must tile the bar without gaps.
func TestWaterfallBarApportionmentStaysFixedWidth(t *testing.T) {
	cases := [][]float64{
		{1, 2, 3, 4, 90, 10},
		{0.01, 0.01, 0.01, 0.01, 0.01, 0.01},
		{1, 0, 0, 0, 0, 0},
		{0, 0, 0, 0, 0, 100},
		{10, 10, 10, 10, 10, 10},
	}
	for i, phases := range cases {
		total := 0.0
		for _, p := range phases {
			total += p
		}
		bar, spans := waterfallBar("x", phases, total, 130)
		if got := len([]rune(bar)); got != waterfallBarWidth {
			t.Fatalf("case %d: bar has %d runes, want %d: %q", i, got, waterfallBarWidth, bar)
		}
		cursor := 1 // len([]rune("x"))
		for _, s := range spans {
			if s.Start != cursor {
				t.Errorf("case %d: span starts at %d, expected %d", i, s.Start, cursor)
			}
			if s.End <= s.Start || s.End > cursor+waterfallBarWidth {
				t.Errorf("case %d: bad span %+v", i, s)
			}
			cursor = s.End
		}
		if blocks := strings.Count(bar, "█"); blocks != cursor-1 {
			t.Errorf("case %d: %d glyphs but spans cover %d", i, blocks, cursor-1)
		}
	}
	if bar, spans := waterfallBar("x", []float64{0, 0, 0, 0, 0, 0}, 0, 130); bar != strings.Repeat(" ", waterfallBarWidth) || len(spans) != 0 {
		t.Errorf("zero-duration bar = %q, spans %+v", bar, spans)
	}
}

// The sequence view is driven by the same ordered visible set as the table,
// and by real Timing phases rather than the recorded wall-clock guess.
func TestWaterfallViewMirrorsVisibleSetAndTiming(t *testing.T) {
	c := newKernelController(t)
	for _, r := range waterfallRecords() {
		c.store.Add(r)
	}
	c.refresh()
	c.setView("waterfall")
	c.place(1280, 800)
	lines := c.ex.waterfall.Lines()
	if len(lines) != 3 || len(c.ex.waterfallIDs) != 3 {
		t.Fatalf("waterfall has %d lines / %d ids", len(lines), len(c.ex.waterfallIDs))
	}
	for i, line := range lines {
		if got := len([]rune(line)); got != waterfallPrefix+waterfallBarWidth+9 {
			t.Errorf("line %d has %d runes: %q", i, got, line)
		}
		if !strings.Contains(line, "█") {
			t.Errorf("line %d has no bar: %q", i, line)
		}
	}
	if !strings.Contains(c.ex.waterfallHeader, "130.0ms") {
		t.Errorf("caption lost the slowest session: %q", c.ex.waterfallHeader)
	}
	// c.visible is ascending by # (Proxyman's default): #1 fast, #2 slow,
	// #3 tunnel. Resolve the lines by record so an order change in the list
	// cannot silently invalidate these assertions.
	slowLine, tunnelLine := -1, -1
	for i, idx := range c.visible {
		r := &c.records[idx]
		if r.Tunnel {
			tunnelLine = i
		} else if r.Timing != nil {
			slowLine = i
		}
	}
	if slowLine < 0 || tunnelLine < 0 {
		t.Fatalf("fixture lost a traced session: slow=%d tunnel=%d", slowLine, tunnelLine)
	}
	if got := c.ex.waterfallSpans[slowLine]; len(got) < 3 {
		t.Errorf("slow session has no phase-coloured runs: %+v", got)
	}
	// A tunnel has no trace, so it gets one neutral bar, not six fake phases.
	// The selected line additionally carries a prefix highlight span.
	barSpans := c.ex.waterfallSpans[tunnelLine]
	if len(barSpans) > 0 && barSpans[0].Start == 0 && barSpans[0].End == waterfallPrefix {
		barSpans = barSpans[1:]
	}
	if len(barSpans) != 1 || barSpans[0].Color != waterfallFallbackColor {
		t.Errorf("tunnel bar should be one neutral run: %+v", barSpans)
	}
	// Filtering the list must filter the waterfall too.
	c.setQuery("flag:tunnel")
	c.Layout(c.tree, nil, 1280, 800)
	if got := len(c.ex.waterfall.Lines()); got != 1 {
		t.Fatalf("filtered waterfall has %d lines", got)
	}
	if !strings.Contains(c.ex.waterfall.Lines()[0], "tunnel.example.com") {
		t.Errorf("filtered line is the wrong session: %q", c.ex.waterfall.Lines()[0])
	}
	if c.ex.waterfallIDs[0] != 3 {
		t.Errorf("filtered ID mapping = %v", c.ex.waterfallIDs)
	}
}

// Clicking a line is the Proxyman Sequence → inspector path. It must resolve
// a stable record ID, not a row index that drifts when the filter changes.
func TestWaterfallLineClickSelectsSession(t *testing.T) {
	c := newKernelController(t)
	for _, r := range waterfallRecords() {
		c.store.Add(r)
	}
	c.refresh()
	c.setView("waterfall")
	c.place(1280, 800)
	b := c.tree.Get(c.ex.waterfall.ElementID()).Layout().Bounds
	y := b.Y
	for ; y < b.Y+b.Height; y++ {
		if c.ex.waterfall.LineAt(y) == 1 {
			break
		}
	}
	if y >= b.Y+b.Height {
		t.Fatalf("line 1 is not reachable inside %+v", b)
	}
	core.NewDispatcher(c.tree).Dispatch(c.ex.waterfall.ElementID(), &event.Event{
		Type: event.MouseDown, Button: event.MouseButtonLeft,
		GlobalX: b.X + 10, GlobalY: y,
	})
	if got := c.selectedID(); got != c.ex.waterfallIDs[1] {
		t.Fatalf("line click selected #%d, want #%d", got, c.ex.waterfallIDs[1])
	}
	if got := c.ex.waterfallSpans[1]; len(got) == 0 || got[0].Color != waterfallSelectedColor ||
		got[0].Start != 0 || got[0].End != waterfallPrefix {
		t.Errorf("selected line is not highlighted: %+v", got)
	}
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.table.SelectedRows(); len(got) != 1 {
		t.Errorf("table selection did not follow the waterfall: %v", got)
	}
}

// Ten tabs must still fit, and the waterfall must render as a real Metal
// frame with readable caption and a clickable text viewport.
func TestWaterfallRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	for _, r := range waterfallRecords() {
		store.Add(r)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("waterfall")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	var tabsWidth float32
	for _, tab := range c.ex.viewTabs.List() {
		tabsWidth += env.cfg.TextRenderer.MeasureText(tab.Label, c.ex.viewTabs.FontSize()) + c.ex.viewTabs.TabPadding()*2
	}
	if b := env.tree.Get(c.ex.viewTabs.ElementID()).Layout().Bounds; tabsWidth > b.Width {
		t.Fatalf("%d tabs need %.0fpt, only %.0fpt available", len(c.ex.viewTabs.List()), tabsWidth, b.Width)
	}
	for name, w := range map[string]widget.Widget{
		"waterfall": c.ex.waterfall, "caption": c.ex.waterfallInfo,
	} {
		if b := env.tree.Get(w.ElementID()).Layout().Bounds; b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("%s has empty real-frame bounds: %+v", name, b)
		}
	}
	info := env.tree.Get(c.ex.waterfallInfo.ElementID()).Layout().Bounds
	if env.cfg.TextRenderer != nil {
		if want := env.cfg.TextRenderer.MeasureText(c.ex.waterfallInfo.Text(), c.ex.waterfallInfo.FontSize()); want > info.Width {
			t.Errorf("waterfall caption needs %.0fpt but has %.0fpt", want, info.Width)
		}
		// Rune count is not width: a full bar of █ is much wider than the
		// same number of spaces. Measure every line and leave room for the
		// widget's left/right padding, or the ms column gets clipped at 2x DPI.
		widest, want := "", float32(0)
		for _, line := range c.ex.waterfall.Lines() {
			if w := env.cfg.TextRenderer.MeasureText(line, 12); w > want {
				widest, want = line, w
			}
		}
		b := env.tree.Get(c.ex.waterfall.ElementID()).Layout().Bounds
		if want > b.Width-2*env.cfg.SpaceSM {
			t.Errorf("waterfall line needs %.0fpt but has %.0fpt: %q", want,
				b.Width-2*env.cfg.SpaceSM, widest)
		}
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_waterfall.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("waterfall frame looks blank: %d distinct colors", n)
	}
}
