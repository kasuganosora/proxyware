package panel

import (
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The reverse boundary audit found three toolbar buttons whose handlers were
// only exercised indirectly. Click each real button so every GUI entry has a
// direct regression to its kernel action.
func TestRemainingToolbarButtonsDispatchToKernel(t *testing.T) {
	c, store, dir := kernelSettingsController(t)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://keep.example.com/x",
		Host: "keep.example.com", Path: "/x", Status: "200",
	})
	store.Add(&localcapture.Record{
		Method: "CONNECT", Host: "tunnel.example.com:443",
		Path: "tunnel.example.com:443", Status: "200", Tunnel: true,
	})
	c.refresh()
	id := c.records[0].ID

	// 导出 → Store.ExportJSON on the configured session file.
	c.SetSessionFile(filepath.Join(dir, "export.json"))
	drainMessages(c)
	clickButton(t, c, c.exportBtn.ElementID())
	if got := waitForFile(t, c.SessionFile()); !strings.Contains(got, "keep.example.com") {
		t.Fatalf("export button did not write the live snapshot: %s", shorten(got, 200))
	}
	_ = waitMessage(t, c)

	// 隧道 → quick filter keeps only CONNECT sessions in c.visible.
	clickButton(t, c, c.filterTun.ElementID())
	if c.quick != "tunnel" {
		t.Fatalf("quick filter = %q, want tunnel", c.quick)
	}
	if len(c.visible) != 1 || !c.records[c.visible[0]].Tunnel {
		t.Fatalf("tunnel filter visible rows = %v", c.visible)
	}

	// 载入 → LoadReplayFromInput resolves the typed #ID through the Store.
	c.rpID.SetValue("#" + strconv.Itoa(id))
	drainMessages(c)
	clickButton(t, c, c.rpLoad.ElementID())
	if c.rpFromID != id {
		t.Fatalf("load button resolved FromID=%d, want %d", c.rpFromID, id)
	}
	if got := c.rpMethod.Value(); got != "GET" {
		t.Fatalf("load button did not fill the editor: method=%q", got)
	}
}
