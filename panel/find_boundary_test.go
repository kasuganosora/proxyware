package panel

import (
	"strings"
	"testing"

	"proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func findController(t *testing.T) *Controller {
	t.Helper()
	c := newKernelController(t)
	c.store.Add(&capture.Record{
		ID: 1, Method: "GET", Host: "api.example.com", Path: "/find", Status: "200",
		ReqBody: "alpha beta alpha", RespBody: "alpha beta alpha gamma alpha",
		ReqRaw: []byte("alpha beta alpha"), RespRaw: []byte("alpha beta alpha gamma alpha"),
	})
	c.refresh()
	c.selectRecordIndex(0)
	c.setMode("response")
	c.place(1280, 800)
	return c
}

// Typing into the real Input must route through OnChange into PlainTextView's
// find engine; SetValue alone would not prove the wiring.
func typeFind(t *testing.T, c *Controller, term string) {
	t.Helper()
	for _, ch := range term {
		core.NewDispatcher(c.tree).Dispatch(c.ex.findInput.ElementID(), &event.Event{
			Type: event.KeyPress, Char: ch,
		})
	}
	if got := c.ex.findInput.Value(); got != term {
		t.Fatalf("find input = %q, want %q", got, term)
	}
}

func TestFindBarSearchesTextAndNavigates(t *testing.T) {
	c := findController(t)
	typeFind(t, c, "alpha")
	if n := c.textView.MatchCount(); n != 3 {
		t.Fatalf("text matches = %d, want 3", n)
	}
	if got := c.ex.findInfo.Text(); got != "1 / 3" {
		t.Errorf("find status = %q", got)
	}
	if _, ok := c.textView.CurrentMatch(); !ok {
		t.Fatal("first match is not active")
	}
	clickButton(t, c, c.ex.findNext.ElementID())
	if got := c.ex.findInfo.Text(); got != "2 / 3" {
		t.Errorf("after next = %q", got)
	}
	clickButton(t, c, c.ex.findPrev.ElementID())
	if got := c.ex.findInfo.Text(); got != "1 / 3" {
		t.Errorf("after prev = %q", got)
	}
	clickButton(t, c, c.ex.findClear.ElementID())
	if c.textView.MatchCount() != 0 || c.ex.findInput.Value() != "" || c.ex.findInfo.Text() != "" {
		t.Errorf("clear left find state: matches=%d value=%q status=%q",
			c.textView.MatchCount(), c.ex.findInput.Value(), c.ex.findInfo.Text())
	}
}

func TestFindBarSearchesHexBytesAndHexNotation(t *testing.T) {
	c := findController(t)
	c.setView("hex")
	c.place(1280, 800)
	typeFind(t, c, "alpha")
	if n := c.hexView.MatchCount(); n != 3 {
		t.Fatalf("literal-byte hex matches = %d, want 3", n)
	}
	if got := c.ex.findInfo.Text(); got != "1 / 3" {
		t.Errorf("hex find status = %q", got)
	}
	start, end, ok := c.hexView.CurrentMatch()
	if !ok || start != 0 || end != 5 {
		t.Errorf("current byte match = [%d,%d), ok=%v", start, end, ok)
	}
	clickButton(t, c, c.ex.findNext.ElementID())
	if got := c.ex.findInfo.Text(); got != "2 / 3" {
		t.Errorf("after hex next = %q", got)
	}
	// "61 6C" is the ASCII bytes for "al", available in all three matches.
	clickButton(t, c, c.ex.findClear.ElementID())
	typeFind(t, c, "61 6C")
	if n := c.hexView.MatchCount(); n != 3 {
		t.Fatalf("hex-notation matches = %d, want 3", n)
	}
	clickButton(t, c, c.ex.findClear.ElementID())
	typeFind(t, c, "zzzz")
	if c.hexView.MatchCount() != 0 || c.ex.findInfo.Text() != "无匹配" {
		t.Errorf("no-match feedback = %q", c.ex.findInfo.Text())
	}
}

func TestFindBarSyncsAcrossViewSwitch(t *testing.T) {
	c := findController(t)
	typeFind(t, c, "alpha")
	if c.textView.MatchCount() != 3 {
		t.Fatal("text search did not run")
	}
	c.setView("hex")
	c.place(1280, 800)
	if got := c.textView.MatchCount(); got != 0 {
		t.Errorf("hidden text inspector kept %d highlights", got)
	}
	if got := c.hexView.MatchCount(); got != 3 {
		t.Errorf("hex view did not pick up the term: %d matches", got)
	}
	if got := c.ex.findInfo.Text(); got != "1 / 3" {
		t.Errorf("status after switch = %q", got)
	}
	c.setView("stats")
	c.place(1280, 800)
	if c.hexView.MatchCount() != 0 || c.textView.MatchCount() != 0 {
		t.Error("aggregate view kept stale find highlights")
	}
	if c.ex.findInfo.Text() != "" {
		t.Errorf("aggregate view kept stale status %q", c.ex.findInfo.Text())
	}
}

func TestFindBarLayoutAndHiding(t *testing.T) {
	c := findController(t)
	m := c.frame.metrics(1280, 800)
	widgets := []widget.Widget{
		c.ex.findInput, c.ex.findNext, c.ex.findPrev, c.ex.findInfo, c.ex.findClear,
	}
	for _, w := range widgets {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 || b.X < m.formX || b.X+b.Width > m.formX+m.formW+1 {
			t.Errorf("find control escapes the form box: %+v", b)
		}
	}
	for i := range widgets {
		a := c.tree.Get(widgets[i].ElementID()).Layout().Bounds
		for j := i + 1; j < len(widgets); j++ {
			b := c.tree.Get(widgets[j].ElementID()).Layout().Bounds
			if a.X < b.X+b.Width && a.X+a.Width > b.X && a.Y < b.Y+b.Height && a.Y+a.Height > b.Y {
				t.Errorf("find control %d overlaps %d", i, j)
			}
		}
	}
	text := c.tree.Get(c.textView.ElementID()).Layout().Bounds
	// The find bar lives on the right half of the inspector tab strip, so
	// the body inspector starts right after the pane header with no extra
	// find-bar inset.
	if text.Y != m.formY+paneHeaderH {
		t.Errorf("text inspector was not placed below the pane header: %+v", text)
	}
	tabs := c.tree.Get(c.ex.viewTabs.ElementID()).Layout().Bounds
	for _, w := range widgets {
		b := c.tree.Get(w.ElementID()).Layout().Bounds
		if b.X < tabs.X+tabs.Width {
			t.Errorf("find control overlaps the view tabs: %+v vs %+v", b, tabs)
		}
		if b.Y+b.Height > m.formY {
			t.Errorf("find control dips into the inspector: %+v", b)
		}
	}
	c.setView("code")
	c.place(1280, 800)
	for _, w := range widgets {
		if b := c.tree.Get(w.ElementID()).Layout().Bounds; b.Width > 0 {
			t.Errorf("find control leaked into the code view: %+v", b)
		}
	}
}

// A real Metal frame catches a find bar that only exists in the tree.
func TestFindBarRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	store.Add(&capture.Record{
		ID: 1, Method: "GET", Host: "api.example.com", Path: "/find", Status: "200",
		RespBody: "alpha beta alpha", RespRaw: []byte("alpha beta alpha"),
	})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.selectRecordIndex(0)
	c.setMode("response")
	c.setView("text")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	typeFind(t, c, "alpha")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if got := c.ex.findInfo.Text(); got != "1 / 2" {
		t.Fatalf("real frame find status = %q", got)
	}
	if env.cfg.TextRenderer != nil {
		b := env.tree.Get(c.ex.findInfo.ElementID()).Layout().Bounds
		if want := env.cfg.TextRenderer.MeasureText(c.ex.findInfo.Text(), c.ex.findInfo.FontSize()); want > b.Width {
			t.Errorf("find status needs %.0fpt but has %.0fpt", want, b.Width)
		}
		// Button.draw uses maxW = bounds.Width - SpaceSM*2 for its label;
		// bounds assertions alone cannot see the ellipsis that follows.
		for _, btn := range []*widget.Button{c.ex.findNext, c.ex.findPrev, c.ex.findClear} {
			bb := env.tree.Get(btn.ElementID()).Layout().Bounds
			want := env.cfg.TextRenderer.MeasureText(btn.Content(), btn.FontSize()) + btn.LabelInset()*2
			if want > bb.Width {
				t.Errorf("%q needs %.0fpt but has %.0fpt", btn.Content(), want, bb.Width)
			}
		}
	}
	for _, w := range []widget.Widget{c.ex.findInput, c.ex.findNext, c.ex.findPrev, c.ex.findClear} {
		if b := env.tree.Get(w.ElementID()).Layout().Bounds; b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("find control has empty real-frame bounds: %+v", b)
		}
	}
	if !strings.Contains(c.textView.Text(), "alpha") {
		t.Errorf("inspector text was not loaded: %q", c.textView.Text())
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_find.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("find frame looks blank: %d distinct colors", n)
	}
}
