package panel

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
)

func addSampleSession(store *localcapture.Store, method, path, status, host, respBody string) {
	store.Add(&localcapture.Record{
		Method: method, URL: "http://" + host + path, Host: host, Path: path,
		Scheme: "http", Source: "proxy", Status: status,
		RespBody: respBody, RespRaw: []byte(respBody),
	})
}

func visiblePaths(c *Controller) []string {
	out := make([]string, 0, len(c.visible))
	for _, i := range c.visible {
		out = append(out, c.records[i].Path)
	}
	sort.Strings(out)
	return out
}

func waitMessage(t *testing.T, c *Controller) string {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case msg := <-c.messages:
			return msg
		default:
			time.Sleep(5 * time.Millisecond)
		}
	}
	t.Fatal("file action did not report a message")
	return ""
}

// The search box drives capture.Filter end to end (constraints are AND'ed),
// and the status line now tells the user a structured query is active.
func TestStructuredFilterReachesSessionList(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	addSampleSession(store, "POST", "/login", "404", "api.example.com", "secret-token")
	addSampleSession(store, "PUT", "/health", "500", "ops.example.com", "")
	addSampleSession(store, "GET", "/tunnel", "TUNNEL", "secure.example.com:443", "")

	check := func(query string, want ...string) {
		t.Helper()
		c.query = query
		c.refresh()
		sort.Strings(want)
		if got := visiblePaths(c); !reflect.DeepEqual(got, want) {
			t.Errorf("query %q -> %v, want %v", query, got, want)
		}
	}
	check("status:4", "/login")
	check("method:post", "/login")
	check("status:2 method:get", "/users")
	check("host:ops", "/health")
	check("body:secret-token", "/login")
	check("id:2", "/login")
	check("/users", "/users") // bare text still works
	check("", "/health", "/login", "/tunnel", "/users")

	c.query = "status:4"
	c.refresh()
	if !strings.Contains(c.statusText.Text(), "结构化筛选") {
		t.Errorf("status line did not mark the structured filter: %q", c.statusText.Text())
	}
	c.query = "/users"
	c.refresh()
	if strings.Contains(c.statusText.Text(), "结构化筛选") {
		t.Errorf("plain text was reported as structured: %q", c.statusText.Text())
	}
}

// Filtering out the selected row must not leave the inspector describing a
// session that is no longer in the list.
func TestFilterFollowsVisibleSelection(t *testing.T) {
	c, store := newReplayController(t)
	addSampleSession(store, "GET", "/users", "200", "api.example.com", "")
	addSampleSession(store, "GET", "/missing", "404", "api.example.com", "")
	addSampleSession(store, "GET", "/health", "204", "api.example.com", "")
	c.refresh()
	c.selected = 0
	c.loadedKey = ""
	c.updateDetail()
	if !strings.Contains(c.metaText.Text(), "/users") {
		t.Fatalf("initial inspector = %q", c.metaText.Text())
	}

	c.query = "status:4"
	c.refresh()
	shown := false
	for _, idx := range c.visible {
		if idx == c.selected {
			shown = true
		}
	}
	if !shown {
		t.Errorf("selection %d is not in visible rows %v", c.selected, c.visible)
	}
	if !strings.Contains(c.metaText.Text(), "/missing") {
		t.Errorf("inspector still shows the filtered-out row: %q", c.metaText.Text())
	}

	c.query = "status:5"
	c.refresh()
	if c.selected != -1 {
		t.Errorf("empty filter should clear the selection, got %d", c.selected)
	}
	if !strings.Contains(c.metaText.Text(), "未选中会话") {
		t.Errorf("empty filter inspector = %q", c.metaText.Text())
	}
}

// A gzip + JSON response must be readable in the Text view, and the metrics
// line must say so while Hex/Replay keep the original wire bytes.
func TestDecodeAndJSONLabelsAppearInMetrics(t *testing.T) {
	c, store := newReplayController(t)
	var gz bytes.Buffer
	zw := gzip.NewWriter(&gz)
	_, _ = zw.Write([]byte(`{"ok":true}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Path: "/gz", Scheme: "http",
		Source: "proxy", Status: "200",
		RespRaw: gz.Bytes(), RespBody: "(compressed)",
		RespHeaders: []localcapture.Header{
			{Key: "Content-Encoding", Value: "gzip"},
			{Key: "Content-Type", Value: "application/json"},
		},
	})
	c.refresh()
	c.selected = 0
	c.loadedKey = ""
	c.updateDetail()

	if got := c.metricsText.Text(); !strings.Contains(got, "已解码 gzip") ||
		!strings.Contains(got, "JSON") {
		t.Errorf("decode/JSON labels missing from metrics: %q", got)
	}
	if got := c.textView.Text(); !strings.Contains(got, `"ok": true`) {
		t.Errorf("text view did not show decoded, pretty-printed JSON: %q", got)
	}
	if got := c.hexView.Data(); !bytes.Equal(got, gz.Bytes()) {
		t.Error("hex view no longer shows the original compressed bytes")
	}
}

// HAR export, JSON import and the auto-save toggle all run off the GUI thread
// and report through the message channel; paths are overridable for tests.
func TestFileActionsExportImportAndAutoSave(t *testing.T) {
	c, store := newReplayController(t)
	dir := t.TempDir()
	c.sessionFile = filepath.Join(dir, "sessions.json")
	c.harFile = filepath.Join(dir, "sessions.har")
	addSampleSession(store, "GET", "/one", "200", "api.example.com", "hi")
	c.refresh()

	c.RunExport()
	if msg := waitMessage(t, c); !strings.Contains(msg, "已导出") {
		t.Errorf("export message = %q", msg)
	}
	if _, err := os.Stat(c.sessionFile); err != nil {
		t.Fatalf("session file missing: %v", err)
	}

	c.RunExportHAR()
	if msg := waitMessage(t, c); !strings.Contains(msg, "HAR") {
		t.Errorf("HAR message = %q", msg)
	}
	har, err := os.ReadFile(c.harFile)
	if err != nil {
		t.Fatalf("HAR file missing: %v", err)
	}
	var parsed map[string]any
	if err := json.Unmarshal(har, &parsed); err != nil {
		t.Fatalf("HAR is not JSON: %v", err)
	}
	if _, ok := parsed["log"]; !ok {
		t.Error("HAR has no log root")
	}

	c.RunImportJSON()
	if msg := waitMessage(t, c); !strings.Contains(msg, "已导入") {
		t.Errorf("import message = %q", msg)
	}
	if store.Len() != 2 {
		t.Errorf("imported sessions = %d, want 2", store.Len())
	}

	c.ToggleAutoSave()
	if msg := waitMessage(t, c); !strings.Contains(msg, "开启") {
		t.Errorf("auto-save message = %q", msg)
	}
	if store.AutoSavePath() != c.sessionFile {
		t.Errorf("auto-save path = %q", store.AutoSavePath())
	}
	if !strings.Contains(c.statusText.Text(), "自动保存") {
		t.Errorf("status line missing auto-save: %q", c.statusText.Text())
	}
	if !menuHasLabel(c, "关闭自动保存") {
		t.Error("menu still offers to enable auto-save after it was enabled")
	}

	c.ToggleAutoSave()
	_ = waitMessage(t, c)
	if store.AutoSavePath() != "" {
		t.Errorf("auto-save not disabled: %q", store.AutoSavePath())
	}
	if !menuHasLabel(c, "开启自动保存") {
		t.Error("menu label did not flip back")
	}
}

func menuHasLabel(c *Controller, label string) bool {
	for _, item := range c.ex.ctxMenu.Items() {
		if item.Label == label {
			return true
		}
	}
	return false
}

func TestContextMenuFileActionsAndViewportClamp(t *testing.T) {
	c, _ := newReplayController(t)
	c.buildContextMenu()
	for _, want := range []string{
		"复制 URL", "导出 HAR（全部）", "导入会话 JSON", "开启自动保存",
	} {
		if !menuHasLabel(c, want) {
			t.Errorf("menu missing %q", want)
		}
	}

	c.set(c.root, 0, 0, 1280, 800)
	x, y := c.clampMenuPosition(1270, 790)
	rect := c.ex.ctxMenu.MenuRect()
	if x < 8 || y < 8 || x+rect.Width > 1280-8 || y+rect.Height > 800-8 {
		t.Errorf("menu escapes the viewport: pos=(%v,%v) rect=%+v", x, y, rect)
	}
}

func TestStatusBarHasNoDanglingSeparator(t *testing.T) {
	c, _ := newReplayController(t)
	c.message = ""
	c.updateStatus()
	if strings.HasSuffix(strings.TrimSpace(c.statusText.Text()), "·") {
		t.Errorf("empty message left a trailing separator: %q", c.statusText.Text())
	}
	c.message = "已导出 1 条会话"
	c.updateStatus()
	if !strings.Contains(c.statusText.Text(), c.message) {
		t.Errorf("message missing from status line: %q", c.statusText.Text())
	}
}

// renderViewFrame produces a real Metal frame for one of the newly wired
// views. These are pixel evidence, not just layout assertions: the previous
// hidden-Plot defect was only visible in a real frame.
func renderViewFrame(t *testing.T, view, query, path string, showMenu bool) {
	t.Helper()
	env := newTestEnv(t, 1280, 800)
	defer env.close()

	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer proxy.Stop()
	if err := proxy.SelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}

	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.selected = 0
	c.loadedKey = ""
	if view == "diff" {
		// Pick two genuinely different sessions before switching, so the frame
		// shows real diff content and updateDetail reports the correct IDs.
		c.ex.diffLeft = c.records[0].ID
		c.ex.diffRight = c.records[1].ID
	}
	if view != "text" {
		c.setView(view)
	} else {
		c.updateDetail()
	}
	if query != "" {
		c.query = query
		c.refresh()
		c.search.SetValue(query) // show the query in the box, not just the placeholder
	}
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if showMenu {
		c.ex.menuRecord = c.records[0].ID
		c.buildContextMenu()
		x, y := c.clampMenuPosition(300, 240)
		c.ex.ctxMenu.Show(x, y)
		if !menuHasLabel(c, "屏蔽此路径") {
			t.Error("menu lost the 屏蔽此路径 entry")
		}
		rect := c.ex.ctxMenu.MenuRect()
		if y+rect.Height > float32(env.height)-8 {
			t.Errorf("menu with the extra entry is clipped: y=%.0f height=%.0f", y, rect.Height)
		}
	}
	env.renderFrames(root, 3)

	img, err := imagecapture.Screenshot(env.backend)
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("%s frame saved: %s (%dx%d)", view, path, img.Bounds().Dx(), img.Bounds().Dy())
	if n := distinctColors(img); n < 20 {
		t.Errorf("%s frame looks blank: %d distinct colors", view, n)
	}
	if view == "stats" {
		b := env.tree.Get(c.ex.plot.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Error("stats view did not lay out the Plot; the empty-bounds fix could be hiding it")
		}
	}
}

func TestWindowStatsFrame(t *testing.T) {
	renderViewFrame(t, "stats", "", "/tmp/proxyware_stats.png", false)
}

func TestWindowHostsFrame(t *testing.T) {
	renderViewFrame(t, "hosts", "", "/tmp/proxyware_hosts.png", false)
}

func TestWindowDiffFrame(t *testing.T) {
	renderViewFrame(t, "diff", "", "/tmp/proxyware_diff.png", false)
}

func TestWindowContextMenuFrame(t *testing.T) {
	renderViewFrame(t, "text", "", "/tmp/proxyware_menu.png", true)
}

func TestWindowStructuredFilterFrame(t *testing.T) {
	renderViewFrame(t, "text", "status:4", "/tmp/proxyware_filter.png", false)
}
