package panel

import "github.com/kasuganosora/ui/widget"

// Spacing system for the Proxyman-style chrome, expressed with the UI
// library's own tokens. Sources are unchanged (macOS / Apple HIG 4pt grid
// with an 8pt dominant rhythm, plus Proxyman's font-coupled row height),
// but the numbers now have one owner: widget/spacing.go in the UI library.
// Keeping a second private scale here is what let host and widget metrics
// drift apart earlier.
//
// Everything is in logical points; the renderer's 2x DPI scale is applied
// once by the backend, never baked into these numbers.
const (
	space1 float32 = widget.Space1 // micro: icon gaps, stacked control gaps
	space2 float32 = widget.Space2 // label-to-control, row inset, small gaps
	space3 float32 = widget.Space3 // standard small spacing
	space4 float32 = widget.Space4 // content padding (window margin, group boxes)
	space5 float32 = widget.Space5 // window content margin
	space6 float32 = widget.Space6 // large spacing, group separation
	space8 float32 = widget.Space8 // section separation

	ctlSmall   float32 = widget.ControlSmall   // compact caption / secondary row
	ctlRegular float32 = widget.ControlRegular // default control, list row, sidebar item
	ctlLarge   float32 = widget.ControlLarge   // emphasized row / default hit target
	ctlXL      float32 = widget.ControlXL      // toolbar-tier control
)

// rowHeight exposes the library's font-coupled compact row height so the
// table, the Key/Value panels and the guards all read the same rhythm.
func (c *Controller) rowHeight(size float32) float32 {
	if c.cfg == nil {
		return widget.CompactRowHeight(nil, size)
	}
	return widget.CompactRowHeight(c.cfg, size)
}

// onGrid reports whether a coordinate sits on the library's 4pt spacing
// grid. CSS flex basis produces fractional heights (e.g. 341.76), so only
// chrome that PostLayout positions absolutely is expected to be aligned.
func onGrid(v float32) bool { return widget.OnGrid(v) }
