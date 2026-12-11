package panel

import (
	"fmt"
	"strconv"
	"strings"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// The Proxyman session list, reproduced from a real 2x reference frame.
// Every number below is a logical point measured on that frame (pixel/2):
// a 31pt status gutter and thirteen columns whose fixed widths add up to
// 770pt. URL is the single auto column, so resizing or dragging the splitter
// preserves the proportions of all the other columns.
//
// The vertical rhythm is deliberately looser than the reference's 19pt rows:
// macOS HIG's large list row (28pt) and column header (32pt) on the 4pt
// grid. The library centres the text vertically, so the extra leading is
// air above and below the glyphs rather than a bigger font.
const (
	listRowH      float32 = 28
	listHeaderH   float32 = 32
	listGutterW   float32 = 31
	listURLColumn         = 1

	// The reference frame's URL column is 232pt wide. On a narrow window the
	// fixed columns already consume ~770pt, so fitting everything used to
	// squeeze URL down to the library's 40pt floor and show only "…".
	// Proxyman keeps the URL readable and lets the tail columns run off the
	// right edge; the library clips that overflow at the table bounds.
	listURLMinWidth float32 = 232

	// Decorations grow with the row so the taller bands do not read as empty.
	listBadgeH float32 = 14
	listDotD   float32 = 10
	listIconD  float32 = 12

	// Reading gutter between the glyphs and the column divider. It is a
	// table-level override of the shared, page-level SpaceMD token.
	listCellInset float32 = 8
)

// Palette sampled from the reference frame. The selected row is a solid
// orange band (#BC6625), method/status are pills, and the left gutter carries
// a 8pt green dot on every captured session.
var (
	listHeaderBg    = uimath.ColorHex("#1F1F1F")
	listCanvasBg    = uimath.ColorHex("#1D1D1D")
	listStripeBg    = uimath.ColorHex("#272727")
	listSelectedBg  = uimath.ColorHex("#BC6625")
	listDivider     = uimath.ColorHex("#333333")
	listDot         = uimath.ColorHex("#60C253")
	listDotError    = uimath.ColorHex("#E0664A")
	listMethodBadge = uimath.ColorHex("#2359A8")
	listMethodAlt   = uimath.ColorHex("#7A4A22")
	listStatusBadge = uimath.ColorHex("#2F4A2C")
	listStatusText  = uimath.ColorHex("#7BD46F")
	listStatusAlt   = uimath.ColorHex("#8B4C30")
	listRowText     = uimath.ColorHex("#D0D0D0")
	listHeaderText  = uimath.ColorHex("#EFEFEF")
	listMutedText   = uimath.ColorHex("#8C8C8C")
	listSelectedTxt = uimath.ColorHex("#FFFFFF")
	listBadgeOnSel  = uimath.ColorHex("#8F4D1A")
	listIconInk     = uimath.ColorHex("#C8C8C8")
)

var listChrome = widget.TableChrome{
	Header:    listHeaderBg,
	Stripe:    listStripeBg,
	Selection: listSelectedBg,
	Divider:   listDivider,
}

// listColumnSpec records the exact widths measured on the reference frame.
// These are content widths: the UI library's SetCellInset adds the reading
// gutter on both sides of each fixed column (v0.4.0+), so no host-side
// compensation is needed and the reference proportions stay untouched.
// minWidth is the one exception: URL declares the reference's 232pt as a
// floor (v0.4.5+) so a narrow window clips the tail columns instead of
// reducing the URL column to a bare ellipsis.
type listColumnSpec struct {
	key, title string
	refWidth   float32 // 0 = auto column
	minWidth   float32 // resolved width floor; 0 = none
	align      widget.TableColumnAlign
	ellipsis   bool
}

var listColumnSpecs = []listColumnSpec{
	{"id", "#", 34, 0, widget.TableAlignRight, false},
	{"url", "URL", 0, listURLMinWidth, widget.TableAlignLeft, true}, // auto
	{"client", "Client", 113, 0, widget.TableAlignLeft, true},
	{"method", "Method", 59, 0, widget.TableAlignLeft, false},
	{"status", "Status", 62, 0, widget.TableAlignLeft, false},
	{"time", "Time", 73, 0, widget.TableAlignLeft, false},
	{"duration", "Duration", 63, 0, widget.TableAlignRight, false},
	{"request", "Request", 58, 0, widget.TableAlignRight, false},
	{"size", "Response", 58, 0, widget.TableAlignRight, false},
	{"ssl", "SSL", 25, 0, widget.TableAlignCenter, false},
	{"edited", "Edited", 37, 0, widget.TableAlignCenter, false},
	{"tools", "Tools", 82, 0, widget.TableAlignLeft, false},
	{"comment", "Comment", 106, 0, widget.TableAlignLeft, true},
}

// listColumns is the exact header order of the reference:
// # · URL · Client · Method · Status · Time · Duration · Request ·
// Response · SSL · Edited · Tools · Comment.
func listColumns() []widget.TableColumn {
	cols := make([]widget.TableColumn, 0, len(listColumnSpecs))
	for _, spec := range listColumnSpecs {
		cols = append(cols, widget.TableColumn{
			ColKey: spec.key, Title: spec.title,
			Width: spec.refWidth, MinWidth: spec.minWidth,
			Align: spec.align, Ellipsis: spec.ellipsis, Sorter: true,
		})
	}
	return cols
}

// listSizeLabel uses Proxyman's human-readable body sizes: "53 bytes",
// "1.05 KB" for small kilobytes and "15.8 KB" above ten.
func listSizeLabel(n int) string {
	if n <= 0 {
		return "-"
	}
	if n < 1024 {
		return fmt.Sprintf("%d bytes", n)
	}
	kb := float64(n) / 1024
	if kb < 10 {
		return fmt.Sprintf("%.2f KB", kb)
	}
	return fmt.Sprintf("%.1f KB", kb)
}

// listResponseSizeLabel keeps a very large response inside the 58pt column
// by using the kernel's compact "K" label once the human-readable KB number
// would not fit. The "+" suffix for capped bodies comes from the kernel too.
func listResponseSizeLabel(r *capture.Record) string {
	if r.RespSize >= 1024*1024 {
		return r.ShortSizeLabel()
	}
	return listSizeLabel(r.RespSize)
}

func listTimeLabel(r *capture.Record) string {
	if r.StartedAt.IsZero() {
		return "-"
	}
	return r.StartedAt.Format("15:04:05.000")
}

func listClientLabel(r *capture.Record) string {
	if r.ClientAddr != "" {
		return r.ClientAddr
	}
	if r.Source != "" {
		return r.Source
	}
	return "-"
}

// listURLLabel prefers the verbatim URL, falling back to the captured
// host/path so imported sessions still show a full address.
func listURLLabel(r *capture.Record) string {
	if r.URL != "" {
		return r.URL
	}
	scheme := r.Scheme
	if scheme == "" {
		scheme = "https"
	}
	if r.Tunnel {
		return scheme + "://" + r.Host
	}
	return scheme + "://" + r.Host + r.Path
}

func (c *Controller) listEditedLabel(r *capture.Record) string {
	if _, ok := c.edited[editKey(r.ID, "request")]; ok {
		return "Yes"
	}
	if _, ok := c.edited[editKey(r.ID, "response")]; ok {
		return "Yes"
	}
	return ""
}

func (c *Controller) listRow(r *capture.Record) []string {
	return []string{
		strconv.Itoa(r.ID),
		listURLLabel(r),
		listClientLabel(r),
		r.Method,
		r.CodeLabel(),
		listTimeLabel(r),
		r.DurationLabel(),
		listSizeLabel(r.ReqSize),
		listResponseSizeLabel(r),
		"", // SSL: geometric lock icon, no text
		c.listEditedLabel(r),
		"", // Tools: geometric copy icon, no text
		r.Note,
	}
}

// listRecord resolves a painted table row back to its capture record. The
// styler and SetRows read the same c.visible snapshot, so decorations can
// never drift onto another session.
func (c *Controller) listRecord(row int) *capture.Record {
	if row < 0 || row >= len(c.visible) {
		return nil
	}
	idx := c.visible[row]
	if idx < 0 || idx >= len(c.records) {
		return nil
	}
	return &c.records[idx]
}

func listStatusLabel(r *capture.Record) string { return r.CodeLabel() }

func listMethodBadgeColor(method string) uimath.Color {
	switch strings.ToUpper(method) {
	case "GET", "POST", "PUT", "PATCH":
		return listMethodBadge
	default:
		return listMethodAlt
	}
}

func listStatusBadgeColor(label string) (badge, text uimath.Color) {
	switch {
	case strings.HasPrefix(label, "2"):
		return listStatusBadge, listStatusText
	case label == "TUNNEL" || label == "..." || label == "ERR":
		return listStatusAlt, listSelectedTxt
	default:
		return listStatusAlt, listSelectedTxt
	}
}

// listStyler paints the parts a plain text Table cannot express: the status
// dot in the row gutter, the method/status pills, the browser favicon and the
// lock / tools glyphs. Text, sorting, selection and clipboard still come from
// the ordinary row model.
func (c *Controller) listStyler() widget.TableStyler {
	return func(row, col int, value string) widget.TableCellStyle {
		r := c.listRecord(row)
		if r == nil {
			return widget.TableCellStyle{}
		}
		selected := c.table.IsRowSelected(row)
		if col == -1 {
			dot := listDot
			if r.Err != "" {
				dot = listDotError
			}
			return widget.TableCellStyle{Dot: dot, DotOffset: 5.5, DotSize: listDotD}
		}
		text := listRowText
		if selected {
			text = listSelectedTxt
		}
		switch col {
		case 1: // URL
			return widget.TableCellStyle{TextColor: text}
		case 2: // Client: a browser-style favicon before the name
			return widget.TableCellStyle{
				TextColor: text, Icon: widget.TableIconBrowser, IconColor: listIconInk, IconSize: listIconD,
			}
		case 3: // Method pill
			badge := listMethodBadgeColor(r.Method)
			if selected {
				badge = listBadgeOnSel
			}
			return widget.TableCellStyle{Badge: badge, BadgeText: listSelectedTxt, BadgePad: 5, BadgeHeight: listBadgeH}
		case 4: // Status pill: green on dark, highlighted on the orange row
			badge, ink := listStatusBadgeColor(listStatusLabel(r))
			if selected {
				badge, ink = listBadgeOnSel, listSelectedTxt
			}
			return widget.TableCellStyle{Badge: badge, BadgeText: ink, BadgePad: 4, BadgeHeight: listBadgeH}
		case 9: // SSL lock
			if r.MITM || r.Tunnel || strings.EqualFold(r.Scheme, "https") {
				return widget.TableCellStyle{Icon: widget.TableIconUnlock, IconColor: listIconInk, IconSize: listIconD}
			}
		case 10: // Edited marker
			if value != "" {
				return widget.TableCellStyle{TextColor: listMutedText}
			}
		case 11: // Tools: an affordance only when something actually fired
			if len(r.Tools) > 0 || len(r.RuleHits) > 0 || r.Breakpoint != "" {
				return widget.TableCellStyle{Icon: widget.TableIconCopy, IconColor: listIconInk, IconSize: listIconD}
			}
		case 12: // Comment
			return widget.TableCellStyle{TextColor: text}
		}
		return widget.TableCellStyle{TextColor: text}
	}
}

// listAutoWidth and listColumnX read the library's resolved geometry
// (ColumnBounds) instead of reconstructing its internal colWidths() here.
// The auto URL column absorbs the inset compensation of every fixed column.
func listAutoWidth(c *Controller) float32 {
	return c.table.ColumnBounds(listURLColumn).Width
}

func listColumnX(c *Controller, col int) float32 {
	return c.table.ColumnBounds(col).X
}

func listColumnRight(c *Controller, col int) float32 {
	b := c.table.ColumnBounds(col)
	return b.X + b.Width
}
