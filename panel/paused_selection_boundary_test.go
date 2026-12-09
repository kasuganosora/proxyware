package panel

import (
	"net/http"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"
)

// pauseTwoExchanges uses the real Intercept path so the pending IDs and their
// ordering come from the kernel, not from hand-built GUI fixtures.
func pauseTwoExchanges(t *testing.T, c *Controller) {
	t.Helper()
	if _, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "pause-all", Enabled: true, Phase: localcapture.BreakRequest,
	}); err != nil {
		t.Fatal(err)
	}
	for i, body := range []string{"one", "two"} {
		req, _ := http.NewRequest("POST", "http://example.com/api", strings.NewReader(body))
		go func(id int, r *http.Request, b string) {
			_, _, _ = c.proxy.Breakpoints.Intercept("request", id+10, r, nil, []byte(b))
		}(i, req, body)
	}
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if len(c.proxy.Breakpoints.PendingList()) == 2 {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("kernel did not register two pending exchanges")
}

func resolvePending(t *testing.T, c *Controller, id string) {
	t.Helper()
	if !c.proxy.Breakpoints.Resolve(id, localcapture.BreakContinue, localcapture.BreakEdit{}) {
		t.Fatalf("resolve %s failed", id)
	}
}

// The paused view reports a stable pending ID in its caption and highlights a
// Table row index. Auto-selection, resolving a different exchange and emptying
// the pending list must keep the two sides aligned.
func TestPausedSelectionFollowsKernelPendingSet(t *testing.T) {
	c := newKernelController(t)
	c.setView("paused")
	pauseTwoExchanges(t, c)
	c.refreshExtras()
	if len(c.ex.pausedIDs) != 2 {
		t.Fatalf("paused IDs = %v", c.ex.pausedIDs)
	}
	first, second := c.ex.pausedIDs[0], c.ex.pausedIDs[1]
	if c.ex.pausedSelected != first {
		t.Fatalf("auto-selection = %q, want %q", c.ex.pausedSelected, first)
	}
	if got := c.ex.pausedTable.SelectedRows(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("auto-selected highlight = %v, want [0]", got)
	}

	// Clicking the second row is what OnRowClick does: remember the ID and
	// let the Table own its highlight.
	c.ex.pausedSelected = second
	c.ex.pausedEditorKey = second
	c.ex.pausedTable.SetSelectedRows([]int{1})
	c.refreshExtras()
	if got := c.ex.pausedTable.SelectedRows(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("clicked highlight = %v, want [1]", got)
	}

	resolvePending(t, c, first)
	c.refreshExtras()
	if c.ex.pausedSelected != second || len(c.ex.pausedIDs) != 1 {
		t.Fatalf("selection drifted: ids=%v selected=%q", c.ex.pausedIDs, c.ex.pausedSelected)
	}
	if got := c.ex.pausedTable.SelectedRows(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("highlight did not follow the pending ID: %v, want [0]", got)
	}

	resolvePending(t, c, second)
	c.refreshExtras()
	if c.ex.pausedSelected != "" || c.ex.pausedEditorKey != "" {
		t.Fatalf("stale paused state: selected=%q key=%q", c.ex.pausedSelected, c.ex.pausedEditorKey)
	}
	if got := c.ex.pausedTable.SelectedRows(); len(got) != 0 {
		t.Fatalf("stale paused highlight: %v", got)
	}
}

// An idle refresh must not repaint the Table's selection.
func TestPausedSelectionRefreshIsIdempotent(t *testing.T) {
	c := newKernelController(t)
	c.setView("paused")
	pauseTwoExchanges(t, c)
	c.refreshExtras()
	before := c.ex.pausedTable.SelectedRows()
	for i := 0; i < 10; i++ {
		c.refreshExtras()
	}
	after := c.ex.pausedTable.SelectedRows()
	if len(before) != 1 || len(after) != 1 || before[0] != after[0] {
		t.Fatalf("selection changed on idle refresh: %v -> %v", before, after)
	}
}
