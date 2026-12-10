package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

func TestJSONLineSpansUseRuneColumns(t *testing.T) {
	// Multibyte keys are the whole point: byte offsets would shift every
	// span that follows them. Indices below are rune columns, not bytes.
	line := `  "名称": "样例", "计数": -12.5, "启用": true`
	spans := jsonLineSpans(line)
	if len(spans) != 6 {
		t.Fatalf("spans = %+v, want 6", spans)
	}
	want := []struct {
		start, end int
		color      uimath.Color
	}{
		{2, 6, jsonKeyColor},
		{8, 12, jsonStringColor},
		{14, 18, jsonKeyColor},
		{20, 25, jsonNumberColor},
		{27, 31, jsonKeyColor},
		{33, 37, jsonLiteralColor},
	}
	for i, w := range want {
		if spans[i].Start != w.start || spans[i].End != w.end {
			t.Errorf("span %d = [%d,%d), want [%d,%d)", i, spans[i].Start, spans[i].End, w.start, w.end)
		}
		if spans[i].Color != w.color {
			t.Errorf("span %d colour = %v, want %v", i, spans[i].Color, w.color)
		}
	}

	// Escaped quotes must not terminate the string early.
	escaped := jsonLineSpans(`"a\"b": 1`)
	if len(escaped) != 2 || escaped[0].End != 6 || escaped[0].Color != jsonKeyColor {
		t.Errorf("escaped string spans = %+v, want key [0,6) + number", escaped)
	}
	// A header-looking line carries no quoted tokens, so nothing is coloured.
	if got := jsonLineSpans("Content-Type: application/json"); len(got) != 0 {
		t.Errorf("non-JSON line was coloured: %+v", got)
	}
}

func TestColumnVisibilityMenuTogglesTable(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	clip := &clipboardPlatform{}
	cfg.Platform = clip
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200"},
		{Method: "POST", Host: "api.example.com", Path: "/two", Status: "201"},
	} {
		store.Add(r)
	}
	c.refresh()
	c.table.SetSelectedRows([]int{0})

	find := func(label string) (widget.ContextMenuItem, bool) {
		for _, it := range c.ex.ctxMenu.Items() {
			if it.Label == label {
				return it, true
			}
		}
		return widget.ContextMenuItem{}, false
	}
	click := func(label string) {
		t.Helper()
		c.buildContextMenu()
		it, ok := find(label)
		if !ok {
			t.Fatalf("menu item %q not found", label)
		}
		if it.Disabled {
			t.Fatalf("menu item %q is disabled", label)
		}
		it.OnClick()
	}

	click("隐藏 Response")
	if c.table.IsColumnVisible(sizeColumnIndex) {
		t.Fatal("size column still visible after hiding")
	}
	if n := len(c.table.VisibleColumns()); n != 12 {
		t.Fatalf("visible columns = %d, want 12", n)
	}
	c.copySelectedRows()
	if n := len(strings.Split(clip.clipboard, "\t")); n != 12 {
		t.Errorf("clipboard has %d columns, want 12: %q", n, clip.clipboard)
	}

	click("显示 Response")
	if !c.table.IsColumnVisible(sizeColumnIndex) {
		t.Fatal("size column did not come back")
	}

	// Hiding every column would leave an empty table; the last one must be
	// protected by a disabled entry.
	for _, title := range []string{"#", "URL", "Client", "Method", "Status", "Time",
		"Duration", "Request", "SSL", "Edited", "Tools", "Comment"} {
		click("隐藏 " + title)
	}
	c.buildContextMenu()
	last, ok := find("隐藏 Response")
	if !ok {
		t.Fatal("last visible column lost its menu entry")
	}
	if !last.Disabled {
		t.Error("last visible column must not be hideable")
	}
}

func TestJSONHighlightOnlyColoursBodyLines(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Path: "/data", Status: "200", Reason: "OK",
		RespHeaders: []localcapture.Header{{Key: "Content-Type", Value: "application/json"}},
		RespBody:    `{"名称":"样例","n":12}`,
	})
	c.refresh()

	if !c.jsonHighlight {
		t.Fatalf("JSON body did not enable highlighting (bodyLine=%d)", c.jsonBodyLine)
	}
	if c.jsonBodyLine < 2 {
		t.Fatalf("body line = %d, expected after status line + headers + blank line", c.jsonBodyLine)
	}
	if got := c.highlightLine(0, "HTTP/1.1 200 OK"); len(got) != 0 {
		t.Errorf("header line was coloured: %+v", got)
	}
	got := c.highlightLine(c.jsonBodyLine, `{"名称":"样例","n":12}`)
	if len(got) != 4 {
		t.Fatalf("body spans = %+v, want 4 (two keys, one string, one number)", got)
	}
	if got[0].Color != jsonKeyColor || got[1].Color != jsonStringColor ||
		got[2].Color != jsonKeyColor || got[3].Color != jsonNumberColor {
		t.Errorf("unexpected span colours: %+v", got)
	}

	// A plain-text body must leave the inspector uncoloured, otherwise header
	// words and prose would pick up JSON colours on every frame.
	c.configureJSONHighlight("HTTP/1.1 200 OK\n\nplain text response", "")
	if c.jsonHighlight {
		t.Error("plain text body enabled JSON highlighting")
	}
	if got := c.highlightLine(2, "plain text response"); len(got) != 0 {
		t.Errorf("plain body line was coloured: %+v", got)
	}
}

// TestTallContextMenuStopsAboveStatusBar guards a real-frame regression: with
// six column toggles the menu grew tall enough to paint over the status bar.
func TestTallContextMenuStopsAboveStatusBar(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	c.Layout(tree, root, 1280, 800)

	c.buildContextMenu()
	x, y := c.clampMenuPosition(300, 240)
	c.ex.ctxMenu.Show(x, y)
	rect := c.ex.ctxMenu.MenuRect()
	limit := float32(800) - statusH - 8
	if rect.Y+rect.Height > limit+0.5 {
		t.Errorf("menu bottom %.1f crosses the status bar at %.1f", rect.Y+rect.Height, limit)
	}
	if rect.Y < 8 {
		t.Errorf("menu top %.1f is clipped above the window", rect.Y)
	}
}
