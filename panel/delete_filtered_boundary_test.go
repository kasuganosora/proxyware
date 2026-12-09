package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// Store.DeleteMatching(Filter) cannot express the GUI's visible set: quick
// filters and the hosts tree narrow it further. The GUI action must delete
// exactly the visible rows, no more.
func TestDeleteFilteredUsesVisibleSetNotKernelFilter(t *testing.T) {
	c, store, _ := spoolBoundaryController(t)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/a", Status: "200"},
		{Method: "GET", Host: "api.example.com", Path: "/b", Status: "500"},
		{Method: "GET", Host: "cdn.example.com", Path: "/c", Status: "500"},
	} {
		store.Add(r)
	}
	c.refresh()
	c.setView("stats")
	clickButton(t, c, c.filterErr.ElementID()) // quick=error, only 4xx/5xx
	c.ex.hostFilters = map[string]bool{"api.example.com": true}
	c.refresh()
	if len(c.visible) != 1 {
		t.Fatalf("visible = %d, want 1 (quick=error + host filter)", len(c.visible))
	}
	kept := make(map[int]bool)
	for _, idx := range c.visible {
		kept[c.records[idx].ID] = true
	}
	// Deleting with the kernel filter alone would remove both 500s.
	if n := len(c.store.Snapshot()); n != 3 {
		t.Fatalf("store has %d sessions, want 3", n)
	}
	clickButton(t, c, c.ex.deleteFilteredBtn.ElementID())
	recs := c.store.Snapshot()
	if len(recs) != 2 {
		t.Fatalf("after delete: %d sessions, want 2", len(recs))
	}
	for _, r := range recs {
		if kept[r.ID] {
			t.Fatalf("visible session #%d should have been deleted", r.ID)
		}
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已删除 1 条") {
		t.Fatalf("feedback = %q", msg)
	}
	// GUI caches and the selection must follow the kernel record set. The
	// quick/host filters are still active, so the remaining cdn.example.com
	// session is correctly invisible; clearing them reveals exactly two.
	if len(c.visible) != 0 {
		t.Fatalf("stale visible rows after delete: %d", len(c.visible))
	}
	c.ex.hostFilters = nil
	clickButton(t, c, c.filterAll.ElementID())
	if len(c.visible) != 2 {
		t.Fatalf("visible list was not refreshed: %d", len(c.visible))
	}
}

func TestDeleteFilteredRefusesToClearWithoutAFilter(t *testing.T) {
	c, store, _ := spoolBoundaryController(t)
	store.Add(&localcapture.Record{Method: "GET", Host: "a.example.com", Status: "200"})
	store.Add(&localcapture.Record{Method: "GET", Host: "b.example.com", Status: "200"})
	c.refresh()
	c.setView("stats")
	clickButton(t, c, c.ex.deleteFilteredBtn.ElementID())
	if got := store.Len(); got != 2 {
		t.Fatalf("unfiltered click deleted %d sessions", 2-got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "请先输入筛选条件") {
		t.Fatalf("feedback = %q", msg)
	}
}

