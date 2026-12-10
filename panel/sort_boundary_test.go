package panel

import (
	"fmt"
	"testing"
	"time"

	"proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
)

func sortFixture(t *testing.T) *Controller {
	t.Helper()
	c := newKernelController(t)
	// Twelve sessions make the lexicographic ID trap visible: "10" < "2".
	sizes := []int{9, 100, 20, 3000, 512, 4096, 33, 700, 11, 2048, 80, 150}
	for i, n := range sizes {
		status := fmt.Sprintf("%d", 200+i%3*100)
		if i == 11 {
			status = "TUNNEL"
		}
		c.store.Add(&capture.Record{Method: "GET", Host: "h.example.com",
			Path: fmt.Sprintf("/p%d", i), Status: status, RespSize: n,
			Tunnel: i == 11})
	}
	c.refresh()
	c.place(1280, 800)
	return c
}

// headerCenter reconstructs the real hit target of a column from the same
// geometry the library uses: gutter, fixed widths and one auto (URL) column.
func headerCenter(c *Controller, col int) (x, y float32) {
	b := c.table.Bounds()
	w := b.Width
	x = listColumnX(b.X, w, col)
	cols := listColumns()
	if cols[col].Width > 0 {
		x += cols[col].Width / 2
	} else {
		x += listAutoWidth(w) / 2
	}
	return x, b.Y + listHeaderH/2
}

func sortVisibleIDs(c *Controller) []int {
	out := make([]int, 0, len(c.visible))
	for _, i := range c.visible {
		out = append(out, c.records[i].ID)
	}
	return out
}

func visibleSizes(c *Controller) []int {
	out := make([]int, 0, len(c.visible))
	for _, i := range c.visible {
		out = append(out, c.records[i].RespSize)
	}
	return out
}

// Table sorts its row strings lexicographically, but the controller re-sets
// those rows from c.visible on every OnSortChange. Numeric columns must use
// their underlying numbers so the painted order is 2 < 10 and 20B < 100B.
func TestNumericColumnsSortByValueNotLabel(t *testing.T) {
	c := sortFixture(t)
	c.ex.sortKey, c.ex.sortDesc = "id", false
	c.refresh()
	want := []int{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12}
	got := sortVisibleIDs(c)
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("ID order = %v, want %v", got, want)
		}
	}
	c.ex.sortKey, c.ex.sortDesc = "size", false
	c.refresh()
	wantSizes := []int{9, 11, 20, 33, 80, 100, 150, 512, 700, 2048, 3000, 4096}
	gotSizes := visibleSizes(c)
	for i := range wantSizes {
		if gotSizes[i] != wantSizes[i] {
			t.Fatalf("size order = %v, want %v", gotSizes, wantSizes)
		}
	}
	// The final Table rows must be in the very same order as c.visible.
	rows := c.table.Rows()
	if len(rows) != len(c.visible) {
		t.Fatalf("table has %d rows for %d visible sessions", len(rows), len(c.visible))
	}
	for ri, idx := range c.visible {
		if rows[ri][0] != fmt.Sprintf("%d", c.records[idx].ID) {
			t.Errorf("row %d shows %q but visible[%d] is #%d", ri, rows[ri][0], ri, c.records[idx].ID)
		}
	}
	c.ex.sortDesc = true
	c.refresh()
	for i, n := range visibleSizes(c) {
		if n != wantSizes[len(wantSizes)-1-i] {
			t.Fatalf("descending size order = %v", visibleSizes(c))
		}
	}
}

func TestStatusSortKeepsNumericCodesBeforeLabels(t *testing.T) {
	c := sortFixture(t)
	c.ex.sortKey, c.ex.sortDesc = "status", false
	c.refresh()
	seenLabel := false
	for _, idx := range c.visible {
		label := c.records[idx].CodeLabel()
		if label == "TUNNEL" {
			seenLabel = true
			continue
		}
		if seenLabel {
			t.Fatalf("a numeric status followed a textual label: %v", sortVisibleIDs(c))
		}
	}
	c.ex.sortDesc = true
	c.refresh()
	if got := c.records[c.visible[0]].CodeLabel(); got != "TUNNEL" {
		t.Fatalf("descending status starts with %q", got)
	}
}

// A real header click goes through Table.sortRows (lexicographic) and then
// OnSortChange → refresh → SetRows. The last step must win.
func TestHeaderClickProducesNumericOrder(t *testing.T) {
	c := sortFixture(t)
	// A real header click on the Response (size) column, not the last one.
	x, y := headerCenter(c, sizeColumnIndex)
	core.NewDispatcher(c.tree).Dispatch(c.table.ElementID(), &event.Event{
		Type: event.MouseClick, GlobalX: x, GlobalY: y,
	})
	if c.ex.sortKey != "size" {
		t.Fatalf("header click sorted %q instead of the size column", c.ex.sortKey)
	}
	got := visibleSizes(c)
	for i := 1; i < len(got); i++ {
		if got[i] < got[i-1] {
			t.Fatalf("size header produced a non-numeric order: %v", got)
		}
	}
	rows := c.table.Rows()
	for ri, idx := range c.visible {
		if rows[ri][sizeColumnIndex] != listResponseSizeLabel(&c.records[idx]) {
			t.Errorf("row %d size cell is out of sync with c.visible", ri)
		}
	}
}

// The column-index constant used by the menu/clipboard tests must describe
// the real column order, not a stale snapshot of it.
func TestSizeColumnIndexMatchesDeclaredColumns(t *testing.T) {
	c := sortFixture(t)
	if got := c.table.Columns()[sizeColumnIndex].ColKey; got != "size" {
		t.Fatalf("sizeColumnIndex %d points at %q", sizeColumnIndex, got)
	}
	if got := tableKeys[sizeColumnIndex]; got != "size" {
		t.Fatalf("tableKeys[%d] = %q", sizeColumnIndex, got)
	}
}

// The new duration column is numeric too: "9.0 ms" vs "100 ms" must not be
// ordered by their display strings.
func TestDurationColumnSortsByMeasuredDuration(t *testing.T) {
	c := newKernelController(t)
	for i, ms := range []int{9, 120, 3, 1500, 40} {
		c.store.Add(&capture.Record{Method: "GET", Host: "h", RespSize: 10,
			Duration: time.Duration(ms) * time.Millisecond, Status: "200"})
		_ = i
	}
	c.refresh()
	c.ex.sortKey, c.ex.sortDesc = "duration", false
	c.refresh()
	want := []int{3, 9, 40, 120, 1500}
	for i, idx := range c.visible {
		if got := c.records[idx].Duration.Milliseconds(); got != int64(want[i]) {
			t.Fatalf("duration order = %v ms, want %v", visibleDurations(c), want)
		}
	}
	hx, hy := headerCenter(c, 6) // Duration
	core.NewDispatcher(c.tree).Dispatch(c.table.ElementID(), &event.Event{
		Type: event.MouseClick, GlobalX: hx, GlobalY: hy,
	})
	if c.ex.sortKey != "duration" {
		t.Fatalf("header click sorted %q instead of duration", c.ex.sortKey)
	}
}

func visibleDurations(c *Controller) []int64 {
	out := make([]int64, 0, len(c.visible))
	for _, i := range c.visible {
		out = append(out, c.records[i].Duration.Milliseconds())
	}
	return out
}
