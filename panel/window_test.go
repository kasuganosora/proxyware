package panel

import (
	"fmt"
	"image"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"

	ui "github.com/kasuganosora/ui"
	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	"github.com/kasuganosora/ui/font"
	"github.com/kasuganosora/ui/font/atlas"
	"github.com/kasuganosora/ui/font/textrender"
	"github.com/kasuganosora/ui/layout"
	"github.com/kasuganosora/ui/platform"
	"github.com/kasuganosora/ui/render"
	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

// TestMain lives in mainthread_test.go: it owns the main OS thread and serves
// AppKit jobs submitted through onMainThread.

type testEnv struct {
	t            *testing.T
	plat         platform.Platform
	win          platform.Window
	backend      render.Backend
	tree         *core.Tree
	cfg          *widget.Config
	buf          *render.CommandBuffer
	textRenderer *textrender.Renderer
	width        int
	height       int
}

func newTestEnv(t *testing.T, width, height int) *testEnv {
	t.Helper()
	var env *testEnv
	err := onMainThread(func() error {
		e, err := createTestEnv(width, height)
		env = e
		return err
	})
	if err != nil {
		t.Fatalf("create visual test environment: %v", err)
	}
	env.t = t
	return env
}

// createTestEnv only runs on the main OS thread (see mainthread_test.go).
func createTestEnv(width, height int) (*testEnv, error) {
	plat := ui.NewPlatform()
	if err := plat.Init(); err != nil {
		return nil, fmt.Errorf("platform init: %w", err)
	}
	win, err := plat.CreateWindow(platform.WindowOptions{
		Title: "Proxyware visual test", Width: width, Height: height,
		Resizable: false, Visible: false, Decorated: true,
	})
	if err != nil {
		plat.Terminate()
		return nil, fmt.Errorf("create window: %w", err)
	}
	backend, err := ui.CreateBackend(ui.BackendMetal, win)
	if err != nil {
		win.Destroy()
		plat.Terminate()
		return nil, fmt.Errorf("backend init: %w", err)
	}
	fw, fh := win.FramebufferSize()
	backend.Resize(fw, fh)
	dpi := backend.DPIScale()

	var fe font.Engine
	if x := ui.NewFontEngine(); x != nil {
		fe = x
	} else if x := ui.FallbackFontEngine(); x != nil {
		fe = x
	} else {
		fe = ui.NewMockEngine()
	}
	mgr := font.NewManager(fe)
	fontID, _ := mgr.RegisterFile("Default", font.WeightRegular, font.StyleNormal, ui.DefaultFont())
	if fontID == font.InvalidFontID {
		fontID, _ = mgr.Register("Default", font.WeightRegular, font.StyleNormal, nil)
	}
	fe.SetDPIScale(dpi)
	glyphAtlas := atlas.New(atlas.Options{Width: 1024, Height: 1024, Backend: backend})
	if err := glyphAtlas.EnsureTexture(); err != nil {
		backend.Destroy()
		win.Destroy()
		plat.Terminate()
		return nil, fmt.Errorf("atlas texture: %w", err)
	}
	// KeepAlive pumps AppKit events during glyph rasterization. Tests can
	// rasterize from their own goroutine, so leave it nil here; renderFrames
	// polls events explicitly on the main thread.
	tr := textrender.New(textrender.Options{
		Manager: mgr, Atlas: glyphAtlas, DPIScale: dpi, Backend: backend,
	})

	cfg := widget.DefaultConfig()
	cfg.TextRenderer = ui.NewTextDrawer(tr, fontID, fe)
	return &testEnv{
		plat: plat, win: win, backend: backend, tree: core.NewTree(), cfg: cfg,
		buf: render.NewCommandBuffer(), textRenderer: tr,
		width: width, height: height,
	}, nil
}

func (e *testEnv) close() {
	if err := onMainThread(func() error {
		e.textRenderer.Destroy()
		e.backend.Destroy()
		e.win.Destroy()
		e.plat.Terminate()
		return nil
	}); err != nil && e.t != nil {
		e.t.Errorf("destroy visual test environment: %v", err)
	}
}

func (e *testEnv) renderFrames(root widget.Widget, n int) {
	if err := onMainThread(func() error {
		for i := 0; i < n; i++ {
			e.plat.PollEvents()
			e.backend.BeginFrame()
			e.textRenderer.BeginFrame()
			e.buf.Reset()
			root.Draw(e.buf)
			_ = e.textRenderer.Upload()
			e.backend.Submit(e.buf)
			e.backend.EndFrame()
		}
		return nil
	}); err != nil && e.t != nil {
		e.t.Fatalf("render frames: %v", err)
	}
}

// screenshot reads the framebuffer on the main OS thread. The returned image
// is a detached copy, so tests can inspect it from their own goroutine.
func (e *testEnv) screenshot() (*image.RGBA, error) {
	var img *image.RGBA
	err := onMainThread(func() error {
		var err error
		img, err = imagecapture.Screenshot(e.backend)
		return err
	})
	return img, err
}

func newController(t *testing.T, tree *core.Tree, cfg *widget.Config,
	store *localcapture.Store, proxy *localcapture.Proxy) (*Controller, widget.Widget) {
	t.Helper()
	root := widget.NewDiv(tree, cfg)
	tree.AppendChild(tree.Root(), root.ElementID())
	return NewFrom(tree, cfg, root, store, proxy), root
}

// TestFilterAndSelection covers the view logic without a GUI backend.
func TestFilterAndSelection(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/v1/users", Status: "200", Reason: "OK"},
		{Method: "POST", Host: "api.example.com", Path: "/v1/login", Status: "401", Reason: "Unauthorized"},
		{Method: "GET", Host: "cdn.example.com", Path: "/app.js", Status: "404", Reason: "Not Found"},
	} {
		store.Add(r)
	}
	c.refresh()
	if len(c.visible) != 3 {
		t.Fatalf("expected 3 visible rows, got %d", len(c.visible))
	}
	// Proxyman's default list is ascending by #, oldest session on top.
	if c.visible[0] != 0 {
		t.Fatalf("oldest session should be first, got index %d", c.visible[0])
	}

	c.query = "login"
	c.refresh()
	if len(c.visible) != 1 {
		t.Fatalf("filter 'login' should leave 1 row, got %d", len(c.visible))
	}
	if c.table.Rows()[0][3] != "POST" {
		t.Fatalf("filtered row is not the POST request: %v", c.table.Rows()[0])
	}

	c.query = ""
	c.selected = c.visible[0]
	c.setMode("request")
	if got := c.textView.Text(); got == "" {
		t.Fatal("request inspector is empty for a selected session")
	}

	c.query = "no-such-host"
	c.refresh()
	if len(c.visible) != 0 || len(c.table.Rows()) != 0 {
		t.Fatal("empty filter result should clear the table")
	}
}

// TestRowShapeMatchesColumns guards the compact table format: Table drops
// surplus cells without warning, and at 2x DPI narrow fixed columns truncate
// long labels, so the status/size columns use short forms.
func TestRowShapeMatchesColumns(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Path: "/v1/users",
		Status: "401", Reason: "Unauthorized", RespSize: 4096, RespTrunc: true,
		Duration: 12 * time.Millisecond,
	})
	store.Add(&localcapture.Record{
		Method: "CONNECT", Host: "secure.example.com:443", Tunnel: true,
		Status: "TUNNEL", RespSize: 2048,
	})
	c.refresh()

	n := len(c.table.Columns())
	if n != len(listColumns()) {
		t.Fatalf("expected %d columns, got %d", len(listColumns()), n)
	}
	for i, row := range c.table.Rows() {
		if len(row) != n {
			t.Fatalf("row %d has %d cells, want %d: %v", i, len(row), n, row)
		}
		if row[4] == "401 Unauthorized" {
			t.Errorf("row %d uses the long status label: %q", i, row[4])
		}
	}
	// Ascending by #, so the tunnel session is the last row.
	rows := c.table.Rows()
	last := rows[len(rows)-1]
	if last[1] != "https://secure.example.com:443" {
		t.Errorf("tunnel URL = %q", last[1])
	}
	if last[4] != "TUNNEL" {
		t.Errorf("tunnel status = %q, want TUNNEL", last[4])
	}
	if last[8] != "2.00 KB" {
		t.Errorf("response size = %q, want 2.00 KB", last[8])
	}
}

// TestQuickFilters covers the new toolbar row: status filters must narrow the
// table without losing the underlying records.
func TestQuickFilters(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	for _, r := range []*localcapture.Record{
		{Method: "GET", Status: "200", Host: "a.example.com", Path: "/ok"},
		{Method: "GET", Status: "404", Host: "a.example.com", Path: "/missing"},
		{Method: "GET", Status: "502", Host: "a.example.com", Path: "/bad"},
		{Method: "CONNECT", Status: "TUNNEL", Host: "secure.example.com:443", Tunnel: true},
	} {
		store.Add(r)
	}
	c.refresh()
	if len(c.visible) != 4 {
		t.Fatalf("expected 4 rows, got %d", len(c.visible))
	}
	c.setQuick("error")
	if len(c.visible) != 2 {
		t.Errorf("error filter = %d rows, want 2", len(c.visible))
	}
	c.setQuick("tunnel")
	if len(c.visible) != 1 || !c.records[c.visible[0]].Tunnel {
		t.Errorf("tunnel filter = %d rows, want 1 tunnel", len(c.visible))
	}
	c.setQuick("")
	if len(c.visible) != 4 {
		t.Errorf("resetting filter = %d rows, want 4", len(c.visible))
	}
}

// TestViewSwitchAndHexEditing proves the HexView is really wired into the
// inspector and that edited bytes are what replay would send.
func TestViewSwitchAndHexEditing(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)

	store.Add(&localcapture.Record{
		Method: "POST", Host: "api.example.com", Path: "/echo", Scheme: "http",
		Status: "200", Reason: "OK",
		ReqRaw: []byte{0x00, 0x00, 0x00}, RespRaw: []byte("OK"),
	})
	c.refresh()
	c.selected = 0
	c.setMode("request")
	c.loadedKey = ""
	c.updateDetail()
	if got := c.hexView.Data(); len(got) != 3 {
		t.Fatalf("HexView did not load the captured request bytes: % X", got)
	}

	c.setView("hex")
	c.place(1280, 800)
	hexBounds := tree.Get(c.hexView.ElementID()).Layout().Bounds
	textBounds := tree.Get(c.textView.ElementID()).Layout().Bounds
	if hexBounds.Width < 100 || hexBounds.Height < 60 {
		t.Errorf("HexView has no real viewport in hex mode: %+v", hexBounds)
	}
	if textBounds.Width > 0 || textBounds.Height > 0 {
		t.Errorf("PlainTextView should be hidden in hex mode: %+v", textBounds)
	}

	// Simulate a real keyboard edit on the HexView: 'A' then 'F' makes 0xAF.
	id := c.hexView.ElementID()
	core.NewDispatcher(tree).Dispatch(id, &event.Event{Type: event.KeyPress, Char: 'A'})
	core.NewDispatcher(tree).Dispatch(id, &event.Event{Type: event.KeyPress, Char: 'F'})
	if got := c.hexView.Data()[0]; got != 0xAF {
		t.Errorf("keyboard edit produced %02X, want AF", got)
	}
	if got := c.currentBody(true); len(got) == 0 || got[0] != 0xAF {
		t.Errorf("replay body did not pick up the edit: % X", got)
	}
	c.setView("text")
	c.place(1280, 800)
	if tree.Get(c.textView.ElementID()).Layout().Bounds.Width < 100 {
		t.Error("PlainTextView did not become visible again")
	}
}

// TestWindowRealFrame renders the actual widget tree into a real Metal
// framebuffer and saves it for visual inspection.
func TestWindowRealFrame(t *testing.T) {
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
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if len(c.records) < 6 {
		t.Fatalf("expected at least 6 captured sessions, got %d", len(c.records))
	}
	// Select a session so the inspector is populated in the screenshot.
	c.selected = 0
	c.mode = "response"
	c.loadedKey = ""
	c.updateDetail()
	c.updateStatus()

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	path := "/tmp/proxyware_ui.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("screenshot saved: %s (%dx%d)", path, img.Bounds().Dx(), img.Bounds().Dy())

	colors := distinctColors(img)
	t.Logf("distinct colors: %d", colors)
	if colors < 20 {
		t.Errorf("frame looks blank: only %d distinct colors", colors)
	}
}

// TestWindowHexFrame proves the hex inspector renders real captured bytes in
// a live Metal frame, not just in the standalone library demo.
func TestWindowHexFrame(t *testing.T) {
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
	c.selected = 0 // the JSON response from the self-test origin
	c.setView("hex")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if c.hexView.Len() == 0 {
		t.Fatal("HexView has no captured bytes to display")
	}

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	path := "/tmp/proxyware_hex.png"
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("hex frame saved: %s (%dx%d), %d bytes in buffer", path,
		img.Bounds().Dx(), img.Bounds().Dy(), c.hexView.Len())
	if n := distinctColors(img); n < 20 {
		t.Errorf("hex frame looks blank: %d distinct colors", n)
	}
}

// TestRunReplayFromController drives the actual toolbar action and waits for
// the background replay goroutine to add a session.
func TestRunReplayFromController(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		_, _ = w.Write(body)
	}))
	defer origin.Close()

	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer proxy.Stop()
	c, _ := newController(t, tree, cfg, store, proxy)

	store.Add(&localcapture.Record{
		Method: "POST", URL: origin.URL + "/echo", Host: strings.TrimPrefix(origin.URL, "http://"),
		Path: "/echo", Scheme: "http", Status: "200", Reason: "OK",
		ReqRaw: []byte("replay-payload"), ReqSize: len("replay-payload"),
		ReqHeaders: []localcapture.Header{{Key: "Content-Type", Value: "text/plain"}},
	})
	c.refresh()
	c.selected = 0
	c.setMode("request")
	c.loadedKey = ""
	c.updateDetail()

	c.RunReplay()
	// The replay session is inserted as pending ("...") before the upstream
	// round trip, so waiting for store.Len() alone races the completion.
	deadline := time.Now().Add(5 * time.Second)
	var last localcapture.Record
	for time.Now().Before(deadline) {
		if recs := store.Snapshot(); len(recs) >= 2 {
			last = recs[len(recs)-1]
			if last.Status != "..." {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if store.Len() != 2 {
		t.Fatalf("replay did not create a new session, store has %d", store.Len())
	}
	if last.Status == "..." {
		t.Fatal("replay session never left the pending state")
	}
	if last.Source != "replay" {
		t.Errorf("new session source = %q, want replay", last.Source)
	}
	if string(last.ReqRaw) != "replay-payload" {
		t.Errorf("replayed body = %q, want replay-payload", last.ReqRaw)
	}
	if last.Status != "200" || !strings.Contains(last.RespBody, "replay-payload") {
		t.Errorf("replay response not captured: status=%q body=%q", last.Status, last.RespBody)
	}
}

func distinctColors(img *image.RGBA) int {
	seen := make(map[uint32]struct{})
	b := img.Bounds()
	for y := b.Min.Y; y < b.Max.Y; y++ {
		for x := b.Min.X; x < b.Max.X; x++ {
			c := img.RGBAAt(x, y)
			key := uint32(c.R)<<24 | uint32(c.G)<<16 | uint32(c.B)<<8 | uint32(c.A)
			seen[key] = struct{}{}
		}
	}
	return len(seen)
}

// TestCSSFrameDrivesMainLayout proves the frame geometry really comes from the
// HTML+CSS engine and not from the old hardcoded constants: CSS computes the
// 84/688/28 row split and the 60% column, PostLayout then follows those bounds.
func TestCSSFrameDrivesMainLayout(t *testing.T) {
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, tree, cfg, store, proxy)

	if c.frame == nil {
		t.Fatal("controller has no CSS frame skeleton")
	}
	// The two inspector surfaces come from the declarative HTML tags.
	if c.hexView != c.frame.hex || c.textView != c.frame.text {
		t.Fatal("inspector views are not the <hexview>/<plaintextview> elements")
	}
	if got := c.hexView.BytesPerRow(); got != 8 {
		t.Errorf("bytes-per-row attribute lost: got %d, want 8", got)
	}
	if !c.hexView.Editable() {
		t.Error("editable attribute lost")
	}
	if c.toolbarBg != c.frame.toolbar || c.detailBg != c.frame.detail || c.statusBg != c.frame.status {
		t.Error("panel backgrounds are not the CSS-owned frame containers")
	}

	c.Layout(tree, root, 1280, 800)
	checks := []struct {
		name string
		got  frameDims
		want frameDims
	}{
		{"toolbar", dimsOf(tree, c.frame.toolbar), frameDims{0, 0, 1280, 64}},
		{"sidebar", dimsOf(tree, c.frame.sidebar), frameDims{0, 64, sidebarW, 712}},
		{"body", dimsOf(tree, c.frame.body), frameDims{0, 64, 1280, 712}},
		{"left", dimsOf(tree, c.frame.left), frameDims{sidebarW, 64, 1280 - sidebarW, 341.8}},
		{"detail", dimsOf(tree, c.frame.detail), frameDims{sidebarW, 405.8, 1280 - sidebarW, 370.2}},
		{"status", dimsOf(tree, c.frame.status), frameDims{0, 776, 1280, 24}},
		{"table follows CSS list", dimsOf(tree, c.table), frameDims{sidebarW, 64, 1280 - sidebarW, 341.8}},
		{"inspector form box", dimsOf(tree, c.frame.form), frameDims{sidebarW, 445.8, 1280 - sidebarW, 330.2}},
		// The find bar shares the inspector tab strip, so the Response body
		// starts below the pane header with a 12pt content inset on both
		// sides (20pt once PlainTextView adds its own text pad).
		{"text view below pane header", dimsOf(tree, c.textView),
			frameDims{sidebarW + (1280-sidebarW-1)/2 + 1 + chromeInset,
				445.8 + paneHeaderH, (1280-sidebarW-1)/2 - 2*chromeInset, 250.2}},
	}
	for _, ck := range checks {
		near(t, ck.name+" X", ck.got.x, ck.want.x)
		near(t, ck.name+" Y", ck.got.y, ck.want.y)
		near(t, ck.name+" W", ck.got.w, ck.want.w)
		near(t, ck.name+" H", ck.got.h, ck.want.h)
	}

	if st := c.frame.toolbar.Style(); st.Height.Amount != 64 {
		t.Errorf("toolbar CSS height = %v, want 64px", st.Height.Amount)
	}
	if st := c.frame.left.Style(); st.FlexBasis.Unit != layout.UnitPercent {
		t.Errorf("list pane CSS flex-basis unit = %v, want percent", st.FlexBasis.Unit)
	} else {
		near(t, "list pane CSS flex-basis", st.FlexBasis.Amount, 48)
	}

	// Dragging the horizontal splitter changes the CSS declaration, not a
	// Go constant; both panes keep the full content width.
	c.ex.splitRatio = 0.70
	c.Layout(tree, root, 1280, 800)
	near(t, "list pane after ratio change", c.frame.left.Bounds().Height, 498.4)
	near(t, "table follows ratio change", c.table.Bounds().Height, 498.4)
	near(t, "detail fills the rest", c.frame.detail.Bounds().Height, 213.6)
	near(t, "list keeps the content width", c.table.Bounds().Width, 1280-sidebarW)
}

type frameDims struct{ x, y, w, h float32 }

func dimsOf(tree *core.Tree, w widget.Widget) frameDims {
	b := tree.Get(w.ElementID()).Layout().Bounds
	return frameDims{b.X, b.Y, b.Width, b.Height}
}

func near(t *testing.T, name string, got, want float32) {
	t.Helper()
	d := got - want
	if d < 0 {
		d = -d
	}
	if d > 1 {
		t.Errorf("%s = %.1f, want %.1f", name, got, want)
	}
}
