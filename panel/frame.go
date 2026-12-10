package panel

import (
	ui "github.com/kasuganosora/ui"
	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/layout"
	"github.com/kasuganosora/ui/widget"
)

// frameHTML is the declarative main frame of the window. The toolbar, the
// left/right split and the status bar are laid out by the UI library's CSS
// engine (CSSLayoutCache) from these styles; the controls on top of them use
// a PostLayout absolute pass, the same pattern cmd/game uses for its window
// manager. That split is deliberate: virtualised surfaces (Table, HexView,
// PlainTextView), floating overlays (ContextMenu, Notification) and the
// draggable Splitter all need pixel-exact bounds that a flex flow cannot
// express, while the frame itself is pure CSS.
//
// <hexview> and <plaintextview> are declared here too instead of being
// constructed in Go: this is the real host that exercises the HTML tags.
const frameHTML = `
<style>
  #root { display:flex; flex-direction:column; width:100%; height:100%; background-color:#1E1E1E; }
  #frame-toolbar { height:64px; flex-shrink:0; background-color:#2D2D30; }
  #frame-body { display:flex; flex-direction:row; flex-grow:1; min-height:0; }
  #frame-sidebar { width:160px; flex-shrink:0; background-color:#252526; }
  #frame-main { display:flex; flex-direction:column; flex-grow:1; min-width:0; }
  #frame-left { flex-basis:48%; flex-grow:0; flex-shrink:0; }
  #frame-detail { flex-grow:1; background-color:#252526; display:flex; flex-direction:column; padding:40px 0 0 0; min-height:0; }
  #frame-form { flex-grow:1; }
  #frame-status { height:24px; flex-shrink:0; background-color:#252526; }
</style>
<div id="root">
  <div id="frame-toolbar"></div>
  <div id="frame-body">
    <div id="frame-sidebar"></div>
    <div id="frame-main">
      <div id="frame-left"></div>
      <div id="frame-detail"><div id="frame-form"></div></div>
    </div>
  </div>
  <div id="frame-status"></div>
  <hexview id="hex-view" bytes-per-row="8" editable style="position:absolute"/>
  <plaintextview id="text-view" style="position:absolute"/>
  <descriptions id="request-headers" title="Request" columns="1" bordered="false" style="position:absolute"/>
  <descriptions id="detail-meta" title="选中会话" columns="2" bordered="true" style="position:absolute"/>
  <rangeinput id="duration-range" min="0" max="1000" step="10" style="position:absolute"/>
  <rangeinput id="size-range" min="0" max="512" step="1" style="position:absolute"/>
</div>`

// frameSkeleton holds the CSS-owned containers and the two declarative
// inspector surfaces. Their Bounds() are the geometry source for place().
type frameSkeleton struct {
	toolbar *widget.Div
	body    *widget.Div
	sidebar *widget.Div
	main    *widget.Div
	left    *widget.Div
	detail  *widget.Div
	form    *widget.Div
	status  *widget.Div
	hex     *widget.HexView
	text    *widget.PlainTextView
	// reqDesc is the Request pane's Key/Value header table; desc is the
	// structured session summary in the Response pane. durRange / sizeRange
	// are the two toolbar sliders; their Low()/High() are the single source
	// of truth for the numeric range filter.
	desc      *widget.Descriptions
	reqDesc   *widget.Descriptions
	durRange  *widget.RangeInput
	sizeRange *widget.RangeInput

	cache     *ui.CSSLayoutCache
	lastRatio float32
	lastW     float32
	lastH     float32

	// warnings carries the parser's non-fatal findings, e.g. a misspelled
	// declarative tag. The controller keeps them so the status line can show
	// them on every refresh instead of silently rendering an empty box.
	warnings []ui.ParseWarning
}

func newFrame(doc *ui.Document) *frameSkeleton {
	must := func(id string, w widget.Widget) widget.Widget {
		if w == nil {
			panic("frame HTML is missing #" + id)
		}
		return w
	}
	asDiv := func(id string) *widget.Div {
		d, ok := must(id, doc.QueryByID(id)).(*widget.Div)
		if !ok {
			panic("frame element #" + id + " is not a Div")
		}
		return d
	}
	hex, ok := must("hex-view", doc.QueryByID("hex-view")).(*widget.HexView)
	if !ok {
		panic("frame element #hex-view is not a HexView")
	}
	text, ok := must("text-view", doc.QueryByID("text-view")).(*widget.PlainTextView)
	if !ok {
		panic("frame element #text-view is not a PlainTextView")
	}
	desc, ok := must("detail-meta", doc.QueryByID("detail-meta")).(*widget.Descriptions)
	if !ok {
		panic("frame element #detail-meta is not a Descriptions")
	}
	reqDesc, ok := must("request-headers", doc.QueryByID("request-headers")).(*widget.Descriptions)
	if !ok {
		panic("frame element #request-headers is not a Descriptions")
	}
	// Proxyman's Request pane is one Key/Value pair per row with no card
	// border, so the declarative tag's "columns" attribute is 1 here. The
	// pane already has a "Request" tab; repeating it as a 24pt title band
	// above the rows doubled the caption and wasted a whole row of space.
	reqDesc.SetTitle("")
	reqDesc.SetHeaderHeight(0)
	durRange, ok := must("duration-range", doc.QueryByID("duration-range")).(*widget.RangeInput)
	if !ok {
		panic("frame element #duration-range is not a RangeInput")
	}
	sizeRange, ok := must("size-range", doc.QueryByID("size-range")).(*widget.RangeInput)
	if !ok {
		panic("frame element #size-range is not a RangeInput")
	}
	return &frameSkeleton{
		toolbar:   asDiv("frame-toolbar"),
		body:      asDiv("frame-body"),
		sidebar:   asDiv("frame-sidebar"),
		main:      asDiv("frame-main"),
		left:      asDiv("frame-left"),
		detail:    asDiv("frame-detail"),
		form:      asDiv("frame-form"),
		status:    asDiv("frame-status"),
		hex:       hex,
		text:      text,
		desc:      desc,
		reqDesc:   reqDesc,
		durRange:  durRange,
		sizeRange: sizeRange,
		cache:     ui.NewCSSLayoutCache(),
		lastRatio: -1,
		warnings:  doc.Warnings(),
	}
}

// rehomeFrame attaches a parsed skeleton to a caller-supplied root. Headless
// frame tests build their own root Div, so they need the exact same HTML+CSS
// tree without going through App.LoadHTML.
func rehomeFrame(root widget.Widget, doc *ui.Document) {
	parsed := doc.Root.Children()[0]
	root.SetStyle(parsed.Style())
	if d, ok := root.(*widget.Div); ok {
		d.SetBgColor(bgPage)
	}
	container, ok := root.(interface{ AppendChild(widget.Widget) })
	if !ok {
		panic("root widget must support AppendChild")
	}
	// Tree.AppendChild reparents; the detached parser root is never drawn.
	for _, child := range parsed.Children() {
		container.AppendChild(child)
	}
}

// absolute marks a control as out of the CSS flow. PostLayout assigns its
// exact bounds, so it must not consume space in the flex column that sizes
// the toolbar / body / status rows.
func absolute(w widget.Widget) {
	st := w.Style()
	st.Position = layout.PositionAbsolute
	w.SetStyle(st)
}

// layout runs the cached CSS engine. The splitter ratio is the only dynamic
// CSS value; changing it invalidates the cache so the top session list follows
// the dragged horizontal divider on the very next frame.
func (f *frameSkeleton) layout(tree *core.Tree, root widget.Widget, w, h float32, cfg *widget.Config, ratio float32) {
	if ratio < 0.35 {
		ratio = 0.35
	}
	if ratio > 0.78 {
		ratio = 0.78
	}
	if ratio != f.lastRatio {
		st := f.left.Style()
		// The CSS engine resolves a column's flex-basis against the main
		// (vertical) size, while a percent height resolves against the cross
		// size (width). FlexBasis is the only declaration that follows the
		// dragged horizontal divider correctly.
		st.FlexBasis = layout.Pct(ratio * 100)
		f.left.SetStyle(st)
		f.cache.Invalidate()
		f.lastRatio = ratio
	}
	if w != f.lastW || h != f.lastH {
		f.cache.Invalidate()
		f.lastW, f.lastH = w, h
	}
	f.cache.Layout(tree, root, w, h, cfg)
}

// frameMetrics is the geometry PostLayout works from. Every value comes from
// a CSS-computed Bounds(); the constants are only a fallback for callers that
// have not run a layout pass yet.
type frameMetrics struct {
	toolbarH  float32
	bodyTop   float32
	bodyH     float32
	statusH   float32
	statusTop float32
	// sidebarW is the Favorites column; leftW is the width of the full-width
	// session list above the inspector (everything right of the sidebar).
	sidebarW float32
	leftW    float32
	rightW   float32
	// listY/listH describe the top session table. The pane tab strip sits
	// between the table and formY.
	listY float32
	listH float32
	// The inspector content rectangle, shared by every view including the
	// replay form. CSS owns its insets and available height.
	formX float32
	formY float32
	formW float32
	formH float32
}

func (f *frameSkeleton) metrics(w, h float32) frameMetrics {
	bodyH := h - toolbarH - statusH
	listH := bodyH * 0.48
	m := frameMetrics{
		toolbarH:  toolbarH,
		bodyTop:   toolbarH,
		bodyH:     bodyH,
		statusH:   statusH,
		statusTop: h - statusH,
		sidebarW:  sidebarW,
		leftW:     w - sidebarW,
		rightW:    w - sidebarW,
		listY:     toolbarH,
		listH:     listH,
		formX:     sidebarW,
		formY:     toolbarH + listH + paneTabH,
		formW:     w - sidebarW,
		formH:     bodyH - listH - paneTabH,
	}
	if f == nil {
		return m
	}
	if b := f.toolbar.Bounds(); b.Height > 0 {
		m.toolbarH = b.Height
		m.bodyTop = b.Y + b.Height
	}
	if b := f.body.Bounds(); b.Height > 0 {
		m.bodyH = b.Height
		m.bodyTop = b.Y
	}
	if b := f.status.Bounds(); b.Height > 0 {
		m.statusH = b.Height
		m.statusTop = b.Y
	}
	if b := f.sidebar.Bounds(); b.Width > 0 {
		m.sidebarW = b.Width
		m.formX = b.Width
	}
	if b := f.left.Bounds(); b.Width > 0 && b.Height > 0 {
		m.leftW = b.Width
		m.rightW = b.Width
		m.listY, m.listH = b.Y, b.Height
	}
	if b := f.detail.Bounds(); b.Width > 0 {
		m.rightW = b.Width
	}
	if b := f.form.Bounds(); b.Width > 0 && b.Height > 0 {
		m.formX, m.formY = b.X, b.Y
		m.formW, m.formH = b.Width, b.Height
	}
	return m
}
