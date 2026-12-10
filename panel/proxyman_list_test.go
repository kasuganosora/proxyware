package panel

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/render"
	"github.com/kasuganosora/ui/widget"
)

// These guards pin the session list to the real Proxyman reference frame:
// exact header order, measured column proportions, the compact rhythm, the
// chrome palette, the badge/dot/icon decoration and the labels. A plain
// "looks like a dark table" is not a reproduction.

var referenceTitles = []string{
	"#", "URL", "Client", "Method", "Status", "Time", "Duration",
	"Request", "Response", "SSL", "Edited", "Tools", "Comment",
}

// referenceWidths are the column widths measured on the reference frame in
// logical points. URL is the auto column, so its reference width is 0 here.
var referenceWidths = []float32{
	34, 0, 113, 59, 62, 73, 63, 58, 58, 25, 37, 82, 106,
}

func TestProxymanListHeaderIsStrictlyReproduced(t *testing.T) {
	c := newKernelController(t)
	c.place(1280, 800)
	cols := c.table.Columns()
	if len(cols) != len(referenceTitles) {
		t.Fatalf("list has %d columns, want %d", len(cols), len(referenceTitles))
	}
	if len(tableKeys) != len(cols) {
		t.Fatalf("tableKeys has %d entries for %d columns", len(tableKeys), len(cols))
	}
	for i, col := range cols {
		if col.Title != referenceTitles[i] {
			t.Errorf("column %d title = %q, want %q", i, col.Title, referenceTitles[i])
		}
		spec := listColumnSpecs[i]
		if spec.refWidth != referenceWidths[i] {
			t.Errorf("column %d reference width drifted: %.0f vs %.0f", i, spec.refWidth, referenceWidths[i])
		}
		if col.Width != spec.refWidth {
			t.Errorf("column %d (%s) content width = %.0f, want reference %.0f",
				i, col.Title, col.Width, spec.refWidth)
		}
		if col.ColKey != tableKeys[i] {
			t.Errorf("column %d key = %q, tableKeys = %q", i, col.ColKey, tableKeys[i])
		}
		if !col.Sorter {
			t.Errorf("column %d (%s) is not sortable", i, col.Title)
		}
	}
	if cols[listURLColumn].Width != 0 {
		t.Error("URL must be the single auto column")
	}
	// macOS large-row rhythm on the 4pt grid: looser than the 19pt reference.
	if listRowH != 28 || listHeaderH != 32 || !onGrid(listRowH) || !onGrid(listHeaderH) {
		t.Errorf("rhythm constants drifted: row %.0f header %.0f", listRowH, listHeaderH)
	}
	if c.table.CellInset() != listCellInset {
		t.Errorf("reading gutter %.0f, want %.0f", c.table.CellInset(), listCellInset)
	}
	if c.table.GutterWidth() != listGutterW || c.table.HeaderHeight() != listHeaderH ||
		c.table.RowHeight() != listRowH {
		t.Errorf("rhythm drifted: gutter %.0f header %.0f row %.0f",
			c.table.GutterWidth(), c.table.HeaderHeight(), c.table.RowHeight())
	}
	// ColumnBounds is the single geometry source. A headless tree has no
	// TextRenderer to measure glyphs with, so the library cannot fit any
	// inset shortfall here and every column stays at its reference width;
	// real frames (with rows) get need-based compensation instead.
	if w := listAutoWidth(c); w < 260 || w > 330 {
		t.Errorf("URL auto width %.1f at 1280pt is out of the expected range", w)
	}
	for i := range listColumnSpecs {
		b := c.table.ColumnBounds(i)
		want := listColumnSpecs[i].refWidth
		if want == 0 {
			want = listAutoWidth(c)
		}
		if b.Width != want {
			t.Errorf("column %d resolved width %.1f, want %.1f", i, b.Width, want)
		}
	}
}

func TestProxymanListChromeIsPainted(t *testing.T) {
	c := newKernelController(t)
	c.store.Add(&capture.Record{Method: "GET", Host: "a.example", Status: "200"})
	c.store.Add(&capture.Record{Method: "POST", Host: "b.example", Status: "202"})
	c.refresh()
	c.place(1280, 800)
	c.table.SetSelectedRows([]int{0})
	buf := render.NewCommandBuffer()
	c.table.Draw(buf)
	want := map[string]uimath.Color{
		"header": listHeaderBg, "stripe": listStripeBg,
		"selection": listSelectedBg, "divider": listDivider,
	}
	for name, color := range want {
		found := 0
		for _, cmd := range buf.Commands() {
			if cmd.Type == render.CmdRect && cmd.Rect != nil && cmd.Rect.FillColor == color {
				found++
			}
		}
		if found == 0 {
			t.Errorf("%s colour %+v was never painted", name, color)
		}
	}
	// No full-width row rule: only the header bottom rule may span the table.
	full := 0
	for _, cmd := range buf.Commands() {
		if cmd.Type == render.CmdRect && cmd.Rect != nil &&
			cmd.Rect.FillColor == listDivider && cmd.Rect.Bounds.Width == c.table.Bounds().Width {
			full++
		}
	}
	if full != 1 {
		t.Errorf("%d full-width hairlines, want only the header bottom rule", full)
	}
}

func TestProxymanListStylerMapsReferenceDecorations(t *testing.T) {
	c := newKernelController(t)
	c.store.Add(&capture.Record{ID: 1, Method: "POST", Host: "a.example", Status: "202",
		ClientAddr: "Google Chrome", MITM: true, Tools: []string{"无缓存"}})
	c.store.Add(&capture.Record{ID: 2, Method: "GET", Host: "b.example", Status: "404", Tunnel: true})
	c.store.Add(&capture.Record{ID: 3, Method: "PATCH", Host: "c.example", Status: "ERR", Err: "boom"})
	c.refresh()
	c.table.SetSelectedRows([]int{0})
	style := c.listStyler()

	if got := style(0, -1, ""); got.Dot != listDot || got.DotOffset <= 0 {
		t.Errorf("gutter dot = %+v", got)
	}
	if got := style(0, -1, ""); got.DotSize != listDotD {
		t.Errorf("gutter dot diameter = %.0f, want %.0f", got.DotSize, listDotD)
	}
	if got := style(2, -1, ""); got.Dot != listDotError {
		t.Errorf("error dot = %+v, want red", got)
	}
	if got := style(0, 2, "Google Chrome"); got.Icon != widget.TableIconBrowser || got.IconSize != listIconD {
		t.Errorf("client favicon = %+v", got)
	}
	if got := style(0, 3, "POST"); got.Badge != listBadgeOnSel || got.BadgeHeight != listBadgeH {
		t.Errorf("selected method badge = %+v, want the dark brown pill", got)
	}
	if got := style(1, 3, "GET"); got.Badge != listMethodBadge {
		t.Errorf("GET badge = %+v, want blue", got)
	}
	if got := style(1, 4, "404"); got.Badge != listStatusAlt {
		t.Errorf("404 badge = %+v, want the warm pill", got)
	}
	if got := style(1, 9, ""); got.Icon != widget.TableIconUnlock {
		t.Errorf("SSL icon = %+v", got)
	}
	if got := style(0, 11, ""); got.Icon != widget.TableIconCopy {
		t.Errorf("tools icon = %+v", got)
	}
	if got := style(1, 0, "2"); got.TextColor != listRowText {
		t.Errorf("row text colour = %+v", got.TextColor)
	}
	if got := style(0, 1, "https://a.example"); got.TextColor != listSelectedTxt {
		t.Errorf("selected URL colour = %+v", got.TextColor)
	}
}

func TestProxymanListRowLabelsMatchReference(t *testing.T) {
	if got := listSizeLabel(53); got != "53 bytes" {
		t.Errorf("small size = %q", got)
	}
	if got := listSizeLabel(15800); got != "15.4 KB" {
		t.Errorf("large size = %q", got)
	}
	if got := listSizeLabel(0); got != "-" {
		t.Errorf("empty size = %q", got)
	}
	stamp := time.Date(2026, 12, 10, 22, 40, 3, 565000000, time.Local)
	r := &capture.Record{ID: 174, Method: "POST", Host: "browser-intake-datadoghq.com",
		Path: "/api/v2/rum", URL: "https://browser-intake-datadoghq.com/api/v2/rum",
		Scheme: "https", Status: "202", StartedAt: stamp, ReqSize: 15800, RespSize: 53,
		Duration: 501 * time.Millisecond, ClientAddr: "Google Chrome", MITM: true,
		Note: "重点排查"}
	c := newKernelController(t)
	c.store.Add(r)
	c.refresh()
	row := c.table.Rows()[0]
	wantID := fmt.Sprintf("%d", c.records[0].ID)
	if len(row) != len(referenceTitles) {
		t.Fatalf("row has %d cells: %v", len(row), row)
	}
	for i, want := range map[int]string{
		0: wantID, 1: "https://browser-intake-datadoghq.com/api/v2/rum",
		2: "Google Chrome", 3: "POST", 4: "202", 5: "22:40:03.565",
		6: "501 ms", 7: "15.4 KB", 8: "53 bytes", 12: "重点排查",
	} {
		if row[i] != want {
			t.Errorf("cell %d (%s) = %q, want %q", i, referenceTitles[i], row[i], want)
		}
	}
	if strings.Join(row[9:12], "") != "" {
		t.Errorf("SSL / Edited / Tools must be icon-only: %v", row[9:12])
	}
	// Ascending # with the ^ caret is Proxyman's default order.
	if got := c.ex.sortKey; got != "id" || c.ex.sortDesc {
		t.Errorf("default sort = %q desc=%v, want ascending id", got, c.ex.sortDesc)
	}
}

// A real Metal frame is the only proof that the reference palette reached
// the backend and that the gutter / pill / stripe geometry lines up.
func TestProxymanListFrameMatchesReferencePalette(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.Layout(env.tree, root, 1280, 800)
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	scale := float64(img.Bounds().Dx()) / 1280
	at := func(x, y float64) (float32, float32, float32) {
		p := img.At(int(x*scale), int(y*scale))
		r, g, b, _ := p.RGBA()
		return float32(r) / 65535, float32(g) / 65535, float32(b) / 65535
	}
	near := func(name string, x, y float64, want uimath.Color) {
		t.Helper()
		r, g, b := at(x, y)
		if diff := abs(r-want.R) + abs(g-want.G) + abs(b-want.B); diff > 0.06 {
			t.Errorf("%s at (%.0f,%.0f) = (%.2f,%.2f,%.2f), want %+v",
				name, x, y, r, g, b, want)
		}
	}
	b := c.table.Bounds()
	rowY := func(row int) float64 { return float64(b.Y + listHeaderH + float32(row)*listRowH + listRowH/2) }
	// Header, selected orange band, alternating row fills.
	near("header", 231, float64(b.Y+listHeaderH/2), listHeaderBg)
	near("selected band", 231, rowY(0), listSelectedBg)
	near("stripe", 231, rowY(1), listStripeBg)
	// The gutter dot is offset from the gutter centre, as in the reference.
	near("green dot", float64(b.X+listGutterW/2+5.5), rowY(0), listDot)
	// Blue method pill, dark green status pill and a vertical hairline.
	// The pill starts at the 8pt inset and its glyphs another pad inside it.
	methodX := float64(listColumnX(c, 3) + listCellInset + 1)
	statusX := float64(listColumnX(c, 4) + listCellInset + 1)
	// Sample the pill's lower edge: the centre of a 14pt pill is glyph ink.
	pillY := rowY(1) + float64(listBadgeH)/2 - 2
	near("method pill", methodX, pillY, listMethodBadge)
	near("status pill", statusX, pillY, listStatusBadge)
	near("column divider", float64(listColumnX(c, 6)), rowY(1), listDivider)
	// Green dots repeat at exactly the compact row rhythm.
	var dots []float64
	for y := rowY(0) - 20; y < rowY(9); y++ {
		r, g, _ := at(float64(b.X+listGutterW/2+5.5), y)
		if g > 0.5 && g > r*1.5 {
			dots = append(dots, y)
		}
	}
	if len(dots) < 20 {
		t.Fatalf("only %d green gutter pixels: dots are missing", len(dots))
	}
	centres := []float64{}
	start := dots[0]
	for i := 1; i <= len(dots); i++ {
		if i == len(dots) || dots[i] > dots[i-1]+1 {
			centres = append(centres, (start+dots[i-1])/2)
			if i < len(dots) {
				start = dots[i]
			}
		}
	}
	if len(centres) < 5 {
		t.Fatalf("found %d gutter dots, want at least 5", len(centres))
	}
	for i := 1; i < len(centres)-1; i++ {
		if d := centres[i] - centres[i-1]; d < float64(listRowH)-1 || d > float64(listRowH)+1 {
			t.Errorf("dot spacing %.1fpt, want the %.0fpt row rhythm (centres %v)", d, listRowH, centres)
		}
	}
}

func abs(v float32) float32 {
	if v < 0 {
		return -v
	}
	return v
}

// Every header and every typical cell value must fit inside the reading
// gutter. Widths come from the library's ColumnBounds and the drawn-width
// measure comes from widget.MeasuredWidth, so no geometry is duplicated.
func TestProxymanListTextFitsInsideReadingGutter(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.Layout(env.tree, root, 1280, 800)
	drawn := func(txt string, size float32) float32 {
		return widget.MeasuredWidth(env.cfg, txt, size)
	}
	width := func(i int) float32 { return c.table.ColumnBounds(i).Width }
	for i, spec := range listColumnSpecs {
		avail := width(i) - 2*listCellInset
		if avail < 16 {
			t.Errorf("%s has only %.0fpt of text space", spec.title, avail)
		}
		if need := drawn(spec.title, 7); need > avail {
			t.Errorf("header %q needs %.1fpt but only %.1fpt is usable", spec.title, need, avail)
		}
	}
	// Representative cell values, including the widest ones the fixture can
	// produce. icon/badge columns reserve their decoration's leading space.
	for _, tc := range []struct {
		col   int
		text  string
		extra float32
	}{
		{0, "174", 0}, {2, "Google Chrome", listIconD + 4},
		{3, "CONNECT", 5}, {4, "TUNNEL", 4}, {5, "22:40:03.565", 0},
		{6, "501 ms", 0}, {7, "15.4 KB", 0}, {8, "53 bytes", 0},
		{12, "重点排查", 0},
	} {
		avail := width(tc.col) - 2*listCellInset - tc.extra
		if need := drawn(tc.text, 7.5); need > avail {
			t.Errorf("%s cell %q needs %.1fpt but only %.1fpt is usable",
				listColumnSpecs[tc.col].title, tc.text, need, avail)
		}
	}
}

// A real frame proves the gutter is actually empty space on BOTH sides of a
// divider: no glyph may sit within 6pt of it on an unselected row. The trailing
// side is where tracked truncation used to push the URL ellipsis onto the line.
func TestProxymanListReadingGutterIsVisibleOnRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.Layout(env.tree, root, 1280, 800)
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	scale := float64(img.Bounds().Dx()) / 1280
	bright := func(x, y float64) bool {
		p := img.At(int(x*scale), int(y*scale))
		r, g, b, _ := p.RGBA()
		return float32(r)/65535 > 0.55 && float32(g)/65535 > 0.55 && float32(b)/65535 > 0.55
	}
	b := c.table.Bounds()
	for _, row := range []int{1, 2, 3} {
		cy := float64(b.Y + listHeaderH + float32(row)*listRowH + listRowH/2)
		for ci, spec := range listColumnSpecs {
			x0 := float64(listColumnX(c, ci))
			x1 := float64(listColumnRight(c, ci))
			for _, edge := range []struct {
				name string
				x    float64
				dir  float64
			}{{"leading", x0, 1}, {"trailing", x1, -1}} {
				ink := 0
				for dx := 1.0; dx < 6; dx += 0.5 {
					for dy := -6.0; dy <= 6; dy += 1 {
						if bright(edge.x+edge.dir*dx, cy+dy) {
							ink++
						}
					}
				}
				if ink > 12 {
					t.Errorf("row %d column %s %s gutter: %d glyph pixels within 6pt of the divider",
						row, spec.title, edge.name, ink)
				}
			}
		}
	}
}

// The URL cell is the one column that truncates with a "…". UI-level tracking
// accumulates per glyph at rasterization, so the ellipsis used to land on the
// Client divider instead of inside the 8pt reading gutter. Inspect the real
// glyph quads from a Metal-backed draw rather than guessing from label widths.
func TestProxymanListTrackedEllipsisStaysInsideItsCell(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	listFixture(t, c, store)
	c.Layout(env.tree, root, 1280, 800)

	buf := render.NewCommandBuffer()
	c.table.Draw(buf)
	b := c.table.Bounds()
	x0 := listColumnX(c, listURLColumn)
	x1 := listColumnRight(c, listURLColumn)
	right := x1 - listCellInset
	top := b.Y + listHeaderH
	glyphs, furthest := 0, float32(0)
	for _, cmd := range buf.Commands() {
		if cmd.Type != render.CmdText || cmd.Text == nil {
			continue
		}
		// TextCmd.X is the cell's text origin, so this selects the URL column's
		// own commands without borrowing glyphs from the neighbouring column.
		if cmd.Text.X < x0 || cmd.Text.X >= x1 {
			continue
		}
		for _, g := range cmd.Text.Glyphs {
			if cy := g.Y + g.Height/2; cy < top || cy > b.Y+b.Height {
				continue
			}
			glyphs++
			if e := g.X + g.Width; e > furthest {
				furthest = e
			}
			if e := g.X + g.Width; e > right+0.5 {
				t.Errorf("URL glyph ends at %.1f, past the %.1f reading gutter", e, right)
			}
		}
	}
	if glyphs == 0 {
		t.Fatal("no URL cell glyphs were drawn")
	}
	// Both the table's text box and the text renderer reserve tracking, so a
	// truncated URL can stop a few glyphs short of the gutter. It must still
	// be near it: otherwise no truncation happened and the guard is moot.
	if furthest < right-16 {
		t.Errorf("URL text stops at %.1f, %.1f short of the gutter: truncation did not happen",
			furthest, right-furthest)
	}
}
