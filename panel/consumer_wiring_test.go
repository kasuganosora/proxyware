package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	ui "github.com/kasuganosora/ui"
	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	"github.com/kasuganosora/ui/platform"
	"github.com/kasuganosora/ui/widget"
)

// clipboardPlatform is the smallest platform.Platform that satisfies the
// widget clipboard contract. These tests exercise host wiring only, so a real
// GUI backend is unnecessary.
type clipboardPlatform struct{ clipboard string }

func (p *clipboardPlatform) Init() error { return nil }
func (p *clipboardPlatform) CreateWindow(platform.WindowOptions) (platform.Window, error) {
	return nil, nil
}
func (p *clipboardPlatform) PollEvents() []event.Event     { return nil }
func (p *clipboardPlatform) ProcessMessages()              {}
func (p *clipboardPlatform) GetClipboardText() string      { return p.clipboard }
func (p *clipboardPlatform) SetClipboardText(s string)     { p.clipboard = s }
func (p *clipboardPlatform) GetPrimaryMonitorDPI() float32 { return 1 }
func (p *clipboardPlatform) GetSystemLocale() string       { return "zh-CN" }
func (p *clipboardPlatform) Terminate()                    {}

// TestFrameWarningsReachStatusBar proves a non-fatal HTML parse finding makes
// it to a pixel-visible surface instead of silently becoming an empty box.
func TestFrameWarningsReachStatusBar(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	if n := len(c.FrameWarnings()); n != 0 {
		t.Fatalf("clean frame reported %d warnings: %+v", n, c.FrameWarnings())
	}
	c.updateStatus()
	if strings.Contains(c.statusText.Text(), "HTML 告警") {
		t.Fatalf("clean status line mentions warnings: %q", c.statusText.Text())
	}

	// A misspelled tag must be reported, not swallowed. Keep all required ids
	// intact so newFrame can still resolve the frame skeleton.
	withTypo := strings.Replace(frameHTML, `<div id="frame-status"></div>`,
		`<div id="frame-status"></div><hexviwe id="probe"/>`, 1)
	probeTree := core.NewTree()
	doc := ui.LoadHTMLDocument(probeTree, widget.DefaultConfig(), withTypo, "")
	f := newFrame(doc)
	if len(f.warnings) != 1 || f.warnings[0].Tag != "hexviwe" {
		t.Fatalf("frame warnings = %+v, want one <hexviwe>", f.warnings)
	}

	c.htmlWarnings = f.warnings
	c.updateStatus()
	got := c.statusText.Text()
	if !strings.Contains(got, "HTML 告警 1") || !strings.Contains(got, "hexviwe") {
		t.Fatalf("status line did not surface the warning: %q", got)
	}
}

// TestCopySelectedRowsUsesTableClipboard verifies the host delegates TSV
// formatting to the library and that v0.2.0 hidden columns do not leak out.
func TestCopySelectedRowsUsesTableClipboard(t *testing.T) {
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
		{Method: "GET", Host: "cdn.example.com", Path: "/three", Status: "404"},
	} {
		store.Add(r)
	}
	c.refresh()

	c.table.SetSelectedRows([]int{0, 1})
	c.copySelectedRows()

	lines := strings.Split(clip.clipboard, "\n")
	if len(lines) != 2 {
		t.Fatalf("copied %d lines, want 2: %q", len(lines), clip.clipboard)
	}
	for i, ln := range lines {
		if n := len(strings.Split(ln, "\t")); n != 13 {
			t.Errorf("line %d has %d columns, want 13: %q", i, n, ln)
		}
	}
	var last string
	for len(c.messages) > 0 {
		last = <-c.messages
	}
	if !strings.Contains(last, "已复制 2 行") {
		t.Errorf("feedback = %q, want the copied row count", last)
	}

	c.table.SetColumnVisible(sizeColumnIndex, false)
	c.copySelectedRows()
	for i, ln := range strings.Split(clip.clipboard, "\n") {
		if n := len(strings.Split(ln, "\t")); n != 12 {
			t.Errorf("hidden column leaked into line %d (%d columns): %q", i, n, ln)
		}
	}
}

// TestHexViewRedoReachableFromDeclarativeFrame proves the <hexview> declared
// in frameHTML is the editable instance the controller uses, and that the
// v0.2.0 redo path is reachable through the tree's key routing.
func TestHexViewRedoReachableFromDeclarativeFrame(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	if c.hexView != c.frame.hex {
		t.Fatal("hexView must come from the declarative <hexview> tag")
	}
	c.setView("hex")
	hint := c.hintText.Text()
	if !strings.Contains(hint, "撤销") || !strings.Contains(hint, "重做") {
		t.Fatalf("hex hint does not advertise undo/redo: %q", hint)
	}

	c.hexView.SetData([]byte{0x12, 0x34})
	id := c.hexView.ElementID()
	dispatch := func(e *event.Event) { core.NewDispatcher(tree).Dispatch(id, e) }

	dispatch(&event.Event{Type: event.KeyPress, Char: 'A'})
	dispatch(&event.Event{Type: event.KeyPress, Char: 'B'})
	if got := c.hexView.Data()[0]; got != 0xAB {
		t.Fatalf("two nibbles produced 0x%02X, want 0xAB", got)
	}
	if !c.hexView.CanUndo() {
		t.Fatal("an edit must create an undo step")
	}
	dispatch(&event.Event{Type: event.KeyDown, Key: event.KeyZ,
		Modifiers: event.Modifiers{Ctrl: true}})
	if got := c.hexView.Data()[0]; got != 0x12 {
		t.Fatalf("undo produced 0x%02X, want 0x12", got)
	}
	if !c.hexView.CanRedo() {
		t.Fatal("undo must create a redo step")
	}
	dispatch(&event.Event{Type: event.KeyDown, Key: event.KeyZ,
		Modifiers: event.Modifiers{Ctrl: true, Shift: true}})
	if got := c.hexView.Data()[0]; got != 0xAB {
		t.Fatalf("redo produced 0x%02X, want 0xAB", got)
	}
}
