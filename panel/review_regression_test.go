package panel

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// These cases came out of the cross-project review. The first one is a
// deliberate negative control: a widget-package unit test dispatches straight
// to an ElementID and bypasses HitTest, so this one drives the real
// HostInput press/release gesture to prove the menu is reachable.
func TestReviewMenuHitTestReachesItem(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(tree, root, 1280, 800)

	clicked := 0
	c.ex.ctxMenu.ClearItems()
	c.ex.ctxMenu.AddItem(widget.ContextMenuItem{Label: "probe", OnClick: func() { clicked++ }})
	c.ex.ctxMenu.Show(300, 240)
	rect := c.ex.ctxMenu.MenuRect()
	y := rect.Y + cfg.SpaceXS + 16
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft,
		GlobalX: 320, GlobalY: y})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft,
		GlobalX: 320, GlobalY: y})
	if clicked != 1 {
		t.Errorf("menu item not activated through real HitTest: clicked=%d hit=%v rect=%+v",
			clicked, tree.HitTest(320, y), rect)
	}
}

// After a filter hides the selected row, the controller follows the first
// visible row; the Table's own highlight set must follow too.
func TestReviewSelectionAfterFilter(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	addSampleSession(store, "GET", "/missing", "404", "api.example.com", "")
	addSampleSession(store, "GET", "/health", "204", "api.example.com", "")
	c.refresh()
	c.table.SetSelectionEnabled(true)
	// visible is newest-first: /health, /missing, /users. Select ONLY the
	// last row (/users, a 200) so the later status:4 filter drops it entirely.
	c.table.SetSelectedRows([]int{2})
	c.selected = c.visible[2]
	c.query = "status:4"
	c.refresh()

	want := -1
	for ri, idx := range c.visible {
		if idx == c.selected {
			want = ri
		}
	}
	rows := c.table.SelectedRows()
	found := false
	for _, r := range rows {
		if r == want {
			found = true
		}
	}
	if !found {
		t.Errorf("controller selection row %d missing from Table selection %v (visible=%v, selected=%d)",
			want, rows, c.visible, c.selected)
	}
}

// c.selected is an index into a snapshot. MaxSessions trimming must not make
// the inspector silently point at a different session.
func TestReviewSelectedIndexAfterTrim(t *testing.T) {
	c, store := newReplayController(t)
	store.SetMaxSessions(3)
	addSampleSession(store, "GET", "/a", "200", "api.example.com", "")
	addSampleSession(store, "GET", "/b", "200", "api.example.com", "")
	addSampleSession(store, "GET", "/c", "200", "api.example.com", "")
	c.refresh()
	c.selected = c.visible[0]
	c.loadedKey = ""
	c.updateDetail()
	before := c.metaText.Text()

	addSampleSession(store, "GET", "/d", "200", "api.example.com", "")
	c.refresh()
	after := c.metaText.Text()
	if strings.Contains(before, "#3") && !strings.Contains(after, "#3") {
		t.Errorf("selection drifted after trim: before=%q after=%q", before, after)
	}
	want := -1
	for ri, idx := range c.visible {
		if idx == c.selected {
			want = ri
		}
	}
	rows := c.table.SelectedRows()
	if len(rows) != 1 || rows[0] != want {
		t.Errorf("Table highlight did not follow trimmed selection: %v, want [%d]", rows, want)
	}
}

// Every path that changes the inspector selection must also translate it into
// the Table's filtered/sorted row space.
func TestReviewSelectRecordIndexSyncsTableHighlight(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/a", "200", "api.example.com", "")
	addSampleSession(store, "GET", "/b", "404", "api.example.com", "")
	addSampleSession(store, "GET", "/c", "204", "api.example.com", "")
	c.refresh()
	c.table.SetSelectionEnabled(true)

	last := c.visible[len(c.visible)-1]
	c.table.SetSelectedRows([]int{0}) // deliberately disagree
	c.selectRecordIndex(last)
	want := -1
	for ri, idx := range c.visible {
		if idx == last {
			want = ri
		}
	}
	if got := c.table.SelectedRows(); len(got) != 1 || got[0] != want {
		t.Errorf("Table highlight = %v, want [%d]", got, want)
	}
}

// The replay header summarises the editable form, so a keystroke must refresh
// it without waiting for a store notification.
func TestReviewReplayEditorHeaderTracksFormEdits(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	c.refresh()
	c.setView("replay")
	if !strings.Contains(c.metaText.Text(), "回放编辑器") {
		t.Fatalf("replay header not shown: %q", c.metaText.Text())
	}
	body := "new-payload"
	c.rpURL.SetValue("http://edited.example.com/changed")
	c.rpMethod.SetValue("PATCH")
	c.rpBody.SetValue(body)
	// Layout runs every frame; updateDetail re-evaluates the detail key.
	c.Layout(c.tree, nil, 1280, 800)
	if !strings.Contains(c.metaText.Text(), "edited.example.com") {
		t.Errorf("header still shows the old URL: %q", c.metaText.Text())
	}
	for _, want := range []string{"PATCH", fmt.Sprintf("请求体 %d bytes", len(body))} {
		if !strings.Contains(c.metricsText.Text(), want) {
			t.Errorf("metrics missing %q: %q", want, c.metricsText.Text())
		}
	}
}

// The selected-session cURL export used a hard-coded filename; hosts must be
// able to redirect it to a temp dir (and the CLI must be able to do the same).
func TestReviewCurlFileIsConfigurable(t *testing.T) {
	c, store := newReplayController(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "custom-export.sh")
	c.SetCurlFile(path)
	addSampleSession(store, "GET", "/one", "200", "api.example.com", "")
	c.refresh()
	c.table.SetSelectionEnabled(true)
	c.table.SetSelectedRows([]int{0})
	c.exportSelected()
	if msg := waitMessage(t, c); !strings.Contains(msg, "已导出") {
		t.Fatalf("export message = %q", msg)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("custom cURL file missing: %v", err)
	}
}

// A CLI-supplied -session-file must re-point an already running auto-save so
// the GUI menu and the background writer never target two different logs.
func TestReviewSessionFileRepointsAutoSave(t *testing.T) {
	c, _ := newReplayController(t)
	dir := t.TempDir()
	first := filepath.Join(dir, "a.json")
	second := filepath.Join(dir, "b.json")
	c.SetSessionFile(first)
	c.ToggleAutoSave()
	_ = waitMessage(t, c)
	if c.store.AutoSavePath() != first {
		t.Fatalf("auto-save path = %q, want %q", c.store.AutoSavePath(), first)
	}
	c.SetSessionFile(second)
	if c.SessionFile() != second || c.store.AutoSavePath() != second {
		t.Errorf("re-point failed: controller=%q store=%q", c.SessionFile(), c.store.AutoSavePath())
	}
}

// A real Metal frame showed the toast sitting on top of the Response button,
// the inspector tabs and the info header. Its rectangle must stay clear of
// every control in the right-hand pane.
func TestReviewToastDoesNotCoverInspectorControls(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	c.refresh()
	c.setView("replay")
	c.showToast("已载入 #1 的请求，可修改后发送")
	c.Layout(c.tree, nil, 1280, 800)

	// 80pt is the Notification's fixed height in the ui library.
	toast := uimath.NewRect(c.ex.toastX, c.ex.toastY, c.ex.toast.Width(), 80)
	if toast.Y+toast.Height > 800-statusH {
		t.Errorf("toast overlaps the status bar: %+v", toast)
	}
	controls := []struct {
		name string
		w    widget.Widget
	}{
		{"Request", c.reqTab}, {"Response", c.respTab},
		{"view tabs", c.ex.viewTabs}, {"发送", c.rpSend}, {"重置", c.rpReset},
		{"次数", c.rpCount}, {"间隔", c.rpInterval},
		{"并发", c.rpConcurrency}, {"批量发送", c.rpBatch},
		{"info header", c.metaText}, {"metrics header", c.metricsText},
		{"URL field", c.rpURL}, {"body field", c.rpBody},
	}
	for _, ctl := range controls {
		node := c.tree.Get(ctl.w.ElementID())
		if node == nil {
			continue
		}
		b := node.Layout().Bounds
		if b.IsEmpty() {
			continue
		}
		if b.X < toast.X+toast.Width && b.X+b.Width > toast.X &&
			b.Y < toast.Y+toast.Height && b.Y+b.Height > toast.Y {
			t.Errorf("toast %+v covers %s %+v", toast, ctl.name, b)
		}
	}
}
