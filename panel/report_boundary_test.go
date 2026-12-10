package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func reportBoundaryController(t *testing.T) (*Controller, *localcapture.Store, string) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	dir := t.TempDir()
	c.SetCSVFile(filepath.Join(dir, "sessions.csv"))
	c.SetReportFile(filepath.Join(dir, "report.md"))
	c.SetHARFile(filepath.Join(dir, "sessions.har"))
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200", RespSize: 120},
		{Method: "POST", Host: "api.example.com", Path: "/two", Status: "500", RespSize: 340},
	} {
		store.Add(r)
	}
	c.refresh()
	c.setView("stats")
	return c, store, dir
}

func waitForFile(t *testing.T, path string) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(path); err == nil {
			return string(b)
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("file %s was never written", path)
	return ""
}

// CSV / Markdown reports and HAR import existed in the kernel and in the
// -check CLI flags, but had no GUI entry at all. Clicking the real buttons
// must produce the same files and restore the same sessions.
func TestReportButtonsReachKernelExportersAndImporter(t *testing.T) {
	c, store, dir := reportBoundaryController(t)

	clickButton(t, c, c.ex.reportCSVBtn.ElementID())
	csv := waitForFile(t, filepath.Join(dir, "sessions.csv"))
	if !strings.Contains(csv, "api.example.com") || !strings.Contains(csv, "/two") {
		t.Fatalf("CSV report does not contain captured sessions: %q", csv)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已导出 CSV") {
		t.Fatalf("CSV feedback = %q", msg)
	}

	clickButton(t, c, c.ex.reportMDBtn.ElementID())
	md := waitForFile(t, filepath.Join(dir, "report.md"))
	if !strings.Contains(md, "api.example.com") {
		t.Fatalf("Markdown report does not contain captured sessions: %q", md)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已导出报告") {
		t.Fatalf("report feedback = %q", msg)
	}

	// The context menu already exported HAR; the new button closes the loop.
	c.ex.menuRecord = c.records[0].ID
	clickMenuItem(t, c, "导出 HAR（全部）")
	har := waitForFile(t, filepath.Join(dir, "sessions.har"))
	if !strings.Contains(har, "\"log\"") || !strings.Contains(har, "/one") {
		t.Fatalf("HAR export looks wrong: %q", shorten(har, 160))
	}
	drainMessages(c)

	store.Clear()
	c.refresh()
	if store.Len() != 0 {
		t.Fatal("store was not cleared")
	}
	clickButton(t, c, c.ex.importHARBtn.ElementID())
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && store.Len() == 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if got := store.Len(); got != 2 {
		t.Fatalf("HAR import restored %d sessions, want 2", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已导入 HAR") {
		t.Fatalf("import feedback = %q", msg)
	}
}

// A GUI entry that is laid out with zero bounds draws nothing. Verify the
// three buttons really sit inside the stats detail rectangle and can be hit
// through the real event dispatcher.
func TestReportButtonsAreHittableInTheStatsFrame(t *testing.T) {
	c, _, _ := reportBoundaryController(t)
	root := c.root
	c.tree.SetLayout(c.tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(c.tree, root, 1280, 800)

	for name, btn := range map[string]*widget.Button{
		"CSV": c.ex.reportCSVBtn, "Markdown": c.ex.reportMDBtn, "HAR": c.ex.importHARBtn,
	} {
		b := c.tree.Get(btn.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("%s button has empty bounds: %+v", name, b)
		}
		if hit := c.tree.HitTest(b.X+b.Width/2, b.Y+b.Height/2); hit != btn.ElementID() {
			t.Fatalf("%s button not hittable at its center: %v", name, hit)
		}
	}
	// Press on the CSV button via HostInput and confirm the kernel writer ran.
	csvPath := c.csvFile
	_ = os.Remove(csvPath)
	b := c.tree.Get(c.ex.reportCSVBtn.ElementID()).Layout().Bounds
	h := core.HostInput{Tree: c.tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft,
		GlobalX: b.X + b.Width/2, GlobalY: b.Y + b.Height/2})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft,
		GlobalX: b.X + b.Width/2, GlobalY: b.Y + b.Height/2})
	waitForFile(t, csvPath)
}

// Real Metal frame: verify the report row is drawn inside the stats view and
// does not collide with the plot or the summary text.
func TestStatsReportButtonsRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200", RespSize: 120},
		{Method: "POST", Host: "api.example.com", Path: "/two", Status: "500", RespSize: 340},
	} {
		store.Add(r)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	plot := env.tree.Get(c.ex.plot.ElementID()).Layout().Bounds
	summary := env.tree.Get(c.ex.statsText.ElementID()).Layout().Bounds
	buttons := []*widget.Button{c.ex.reportCSVBtn, c.ex.reportMDBtn, c.ex.importHARBtn,
		c.ex.deleteFilteredBtn}
	var prev uimath.Rect
	for i, btn := range buttons {
		b := env.tree.Get(btn.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("report button %d has empty real-frame bounds", i)
		}
		if b.Y < summary.Y+summary.Height {
			t.Errorf("button %d overlaps the summary text: %+v vs %+v", i, b, summary)
		}
		if i > 0 && b.X < prev.X+prev.Width {
			t.Errorf("report buttons overlap: %+v and %+v", prev, b)
		}
		if b.X+b.Width > plot.X+plot.Width {
			t.Errorf("report button %d overflows the detail column", i)
		}
		prev = b
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_stats_reports.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("stats frame looks blank: %d distinct colors", n)
	}
}
