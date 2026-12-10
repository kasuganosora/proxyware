package panel

import "github.com/kasuganosora/ui/widget"

// Spacing system for the Proxyman-style chrome. Two sources, deliberately
// reconciled:
//
//   - macOS / Apple HIG: a 4pt spacing scale (4 micro, 8 label-to-control,
//     12 section, 16 content, 20 window, 24 group) and ONE control-height
//     ladder shared by all widget families (16 mini / 20 small / 24 regular /
//     28 large / 36 XL). The macOS design kit uses a 20pt table row, a 28pt
//     column header and 24pt sidebar items; 13pt body text has a 16pt line
//     box. Hard 8pt-only grids are too loose for caption-sized text, so 4pt
//     is the base grid and 8pt the dominant rhythm.
//   - Proxyman: row height is a function of the font size
//     (22 + (fontSize-11)*2), not an independent constant. That coupling
//     lives in widget.CompactRowHeight (v0.3.1+) so the host and the
//     Key/Value renderer cannot drift.
//
// Everything below is in logical points; the renderer's 2x DPI scale is
// applied once by the backend, never baked into these numbers.
const (
	space1 float32 = 4  // micro: icon gaps, stacked control gaps
	space2 float32 = 8  // label-to-control, row inset, small gaps
	space3 float32 = 12 // standard small spacing
	space4 float32 = 16 // content padding (window margin, group boxes)
	space5 float32 = 20 // window content margin
	space6 float32 = 24 // large spacing, group separation
	space8 float32 = 32 // section separation

	ctlSmall   float32 = 20 // compact caption / secondary row
	ctlRegular float32 = 24 // default control, list row, sidebar item
	ctlLarge   float32 = 28 // emphasized row / default hit target
	ctlXL      float32 = 36 // toolbar-tier control
)

// rowHeight exposes the library's font-coupled compact row height so the
// table, the Key/Value panels and the guards all read the same rhythm.
func (c *Controller) rowHeight(size float32) float32 {
	if c.cfg == nil {
		return widget.CompactRowHeight(nil, size)
	}
	return widget.CompactRowHeight(c.cfg, size)
}

// onGrid reports whether a coordinate sits on the 4pt spacing grid. The CSS
// flex basis produces fractional heights (e.g. 341.76), so only chrome that
// PostLayout positions absolutely is expected to be grid-aligned.
func onGrid(v float32) bool {
	q := v / space1
	return q >= 0 && q == float32(int(q))
}
