// Package panel builds the Proxyware main window on top of the GoUI
// widget set. The main frame is declared in HTML+CSS and computed by
// CSSLayoutCache (see frame.go); controls that need pixel-exact bounds are
// positioned in a PostLayout pass, the pattern cmd/game uses for its windows.
package panel

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"proxyware/capture"

	ui "github.com/kasuganosora/ui"
	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// Each cached spool body can be up to capture.MaxSpoolBodyRead, so the GUI
// keeps only a handful at a time. Record IDs are monotonic, so the smallest
// cached ID is the oldest and can be evicted deterministically.
const maxCachedSpoolBodies = 4

const (
	// Proxyman-style chrome: a 36pt window toolbar, a 28pt filter/tab row,
	// a Favorites sidebar, a compact 24pt table and two inspector panes.
	toolbarH   float32 = 64
	toolbarRow float32 = ctlXL
	statusH    float32 = ctlRegular
	sidebarW   float32 = 160
	paneTabH   float32 = 40 // widget.Tabs' fixed tabHeaderHeight
	// paneHeaderH = tab band (24) + summary (20) + metrics (20) + four
	// 4pt gaps, so the inspector starts on an 8pt boundary.
	paneHeaderH float32 = 80
)

// On-disk paths shared by the GUI file actions and the CLI persistence flags.
// They are overridable per Controller so tests never write into the repo.
const (
	DefaultSessionFile = "proxyware-sessions.json"
	DefaultHARFile     = "proxyware-sessions.har"
	DefaultCurlFile    = "proxyware-selected.sh"
	DefaultCSVFile     = "proxyware-sessions.csv"
	DefaultReportFile  = "proxyware-report.md"
	DefaultConfigFile  = "proxyware-config.json"
	DefaultPostmanFile = "proxyware-api.postman_collection.json"
)

// Controller owns the widget tree and the view state. All widget access runs
// on the GUI thread; capture/replay goroutines only talk to capture.Store.
type Controller struct {
	tree  *core.Tree
	cfg   *widget.Config
	store *capture.Store
	proxy *capture.Proxy

	root  widget.Widget
	frame *frameSkeleton
	// tableRowH is the font-coupled list row height, shared by the virtual
	// scroll math and the Table itself (Proxyman's 22+(fontSize-11)*2).
	tableRowH   float32
	toolbarBg   *widget.Div
	detailBg    *widget.Div
	statusBg    *widget.Div
	divider     *widget.Div
	title       *widget.Text
	stateText   *widget.Text
	statusText  *widget.Text
	metaText    *widget.Text
	metricsText *widget.Text
	hintText    *widget.Text
	table       *widget.Table
	search      *widget.Input
	toggleBtn   *widget.Button
	clearBtn    *widget.Button
	testBtn     *widget.Button
	reqTab      *widget.Button
	respTab     *widget.Button
	filterAll   *widget.Button
	filterErr   *widget.Button
	filterTun   *widget.Button
	replayBtn   *widget.Button
	exportBtn   *widget.Button
	// Proxyman-style chrome: Favorites sidebar, Request/Response pane tab
	// strips and the hairlines that separate the three regions.
	sidebarTitle   *widget.Text
	sidebarSaved   *widget.Text
	sidebarAll     *widget.Button
	sidebarPin     *widget.Button
	sidebarDomains *widget.Button
	reqTabsText    *widget.Text
	respTabsText   *widget.Text
	sideDivider    *widget.Div
	listDivider    *widget.Div
	paneDivider    *widget.Div
	stripDivider   *widget.Div
	textView       *widget.PlainTextView
	hexView        *widget.HexView

	// Replay editor: specify any captured session by #ID, then edit every
	// part of the request before sending it as a new replay session.
	replayWidgets []widget.Widget
	rpLabels      []*widget.Text
	rpID          *widget.Input
	rpMethod      *widget.Input
	rpURL         *widget.Input
	rpHeaders     *widget.TextArea
	rpBody        *widget.TextArea
	rpLoad        *widget.Button
	rpSend        *widget.Button
	rpReset       *widget.Button
	// Advanced Repeat: repeat the same specified request N times with a
	// configurable interval and in-flight cap, mirroring Proxyman's
	// "Repeat Advanced". These live on their own row of the replay form.
	rpCount       *widget.Input
	rpInterval    *widget.Input
	rpConcurrency *widget.Input
	rpBatch       *widget.Button
	rpNew         *widget.Button // Compose: clear the form for a brand-new request
	rpInfo        *widget.Text
	rpFromID      int

	records  []capture.Record // snapshot, oldest first
	visible  []int            // indices into records, newest first
	selected int              // index into records, -1 = none
	query    string
	quick    string // "" | "error" | "tunnel"
	mode     string // "request" | "response"
	view     string // "text" | "hex" | "replay"
	message  string
	scrollY  float32
	messages chan string

	// Mirrors Proxy.ServeError() on the GUI thread. Layout() is the only
	// per-frame hook, and a dead listener emits no store notification.
	// serveErrorFn is an injectable state source so the GUI contract can be
	// tested without reaching into the capture package's internals.
	serveErrText string
	serveErrorFn func() error
	lastRunning  bool

	// The kernel state text claims to be a live projection of the proxy's
	// getters, but those getters emit no notification (unlike Store.Changed
	// and Breakpoints.Changes). Layout() therefore compares a cheap signature
	// every frame so out-of-band changes like SetMITMHosts still show up.
	lastKernelState string

	// Hex edits are kept per (record, side) so switching tabs and frames does
	// not discard them, and replay can pick up the edited request bytes.
	edited    map[string][]byte
	loadedKey string

	// spoolBodies caches full response bodies read on demand from the kernel's
	// body-spool files, keyed by the stable record ID. Only an explicit GUI
	// action fills it, so no frame ever re-reads a large file.
	spoolBodies map[int][]byte

	// File actions from the second-layer capture API. The paths are fields so
	// a test can point them at a temp dir instead of the working directory.
	sessionFile string
	harFile     string
	curlFile    string
	csvFile     string
	reportFile  string
	configFile  string
	postmanFile string

	// ex owns the widgets added in features.go (tabs, context menu, toast,
	// splitter, diff/stats/host views).
	ex *extras

	// The rule editor reuses the rules view rectangle. ruleEditingID is empty
	// when creating a new rule; otherwise it is the ID being edited.
	ruleEditorOpen bool
	ruleEditingID  string
	// breakEditorOpen uses the same editor widgets from the paused view to
	// edit the full breakpoint-rule list as one JSON document.
	breakEditorOpen bool
	// kernelEditorMode is "" | "mitm-hosts" | "annotate" | "tools" | "config".
	// The stats view owns one compact JSON editor shared by all kernel surfaces.
	kernelEditorMode string
	// caDir is resolved from -ca-dir (or the default config dir) so a GUI
	// MITM toggle reuses exactly the CA the CLI would have created.
	caDir string
	// controlAPI is the loopback control plane address from -api-addr. Empty
	// means the control plane is off; the setup copy is its GUI visibility.
	controlAPI string

	// htmlWarnings are the non-fatal HTML parse findings from frameHTML.
	// They live on the controller so the status line keeps reporting them
	// after the frame that built the tree, not only during that one frame.
	htmlWarnings []ui.ParseWarning

	// jsonHighlight is recomputed only when the inspector text changes; the
	// highlighter callback itself runs for every visible line on every frame.
	jsonSource      string
	jsonHighlight   bool
	jsonBodyLine    int
	jsonBodyEndLine int

	// descKey guards the Descriptions item rebuild: updateDetail runs on every
	// frame, but the key/value pairs only change with the selected record.
	descKey string
	// reqKey guards the Request pane's header table rebuild.
	reqKey string
}

// New builds the App's widget tree from the declarative HTML+CSS frame and
// returns the controller whose Layout method must be installed with
// app.SetOnLayout.
func New(app *ui.App, store *capture.Store, proxy *capture.Proxy) *Controller {
	doc := app.LoadHTML(frameHTML)
	f := newFrame(doc)
	return buildController(app.Tree(), app.Config(), doc.Root.Children()[0], store, proxy, f)
}

// NewFrom builds the same tree against an arbitrary tree/root pair. Headless
// frame tests use it with an off-screen Metal window; it parses the identical
// frameHTML and re-homes the skeleton under the supplied root so the CSS
// layout path under test is byte-for-byte the same as the real app.
func NewFrom(tree *core.Tree, cfg *widget.Config, root widget.Widget,
	store *capture.Store, proxy *capture.Proxy) *Controller {
	doc := ui.LoadHTMLDocument(tree, cfg, frameHTML, "")
	rehomeFrame(root, doc)
	return buildController(tree, cfg, root, store, proxy, newFrame(doc))
}

func buildController(tree *core.Tree, cfg *widget.Config, root widget.Widget,
	store *capture.Store, proxy *capture.Proxy, f *frameSkeleton) *Controller {

	applyTheme(cfg)

	type container interface{ AppendChild(widget.Widget) }
	parent, ok := root.(container)
	if !ok {
		panic("root widget must support AppendChild")
	}
	if d, ok := root.(*widget.Div); ok {
		d.SetBgColor(bgPage)
	}

	c := &Controller{
		// listRowH is the measured Proxyman compact list rhythm. The
		// font-coupled rowHeight() still drives the Key/Value inspector.
		tree: tree, cfg: cfg, tableRowH: listRowH,
		store: store, proxy: proxy, root: root, frame: f,
		selected: -1, mode: "response", view: "text",
		messages:     make(chan string, 16),
		serveErrorFn: proxy.ServeError,
		lastRunning:  proxy.Running(),
		edited:       make(map[string][]byte),
		spoolBodies:  make(map[int][]byte),
		sessionFile:  DefaultSessionFile, harFile: DefaultHARFile,
		curlFile: DefaultCurlFile, csvFile: DefaultCSVFile,
		reportFile: DefaultReportFile, configFile: DefaultConfigFile,
		postmanFile:  DefaultPostmanFile,
		htmlWarnings: f.warnings,
	}

	// The three panel backgrounds are the CSS-owned frame containers. Only
	// the 1px divider is a programmatic overlay; it is appended first so it
	// stays behind the controls.
	c.toolbarBg = f.toolbar
	c.detailBg = f.detail
	c.statusBg = f.status
	c.statusBg.SetBgColor(bgStatus)
	c.divider = widget.NewDiv(tree, cfg)
	c.divider.SetBgColor(lineClr)
	absolute(c.divider)
	parent.AppendChild(c.divider)
	dividers := []*widget.Div{
		widget.NewDiv(tree, cfg), widget.NewDiv(tree, cfg),
		widget.NewDiv(tree, cfg), widget.NewDiv(tree, cfg),
	}
	c.sideDivider, c.listDivider = dividers[0], dividers[1]
	c.paneDivider, c.stripDivider = dividers[2], dividers[3]
	for _, d := range dividers {
		d.SetBgColor(lineClr)
		absolute(d)
		parent.AppendChild(d)
	}

	c.title = widget.NewText(tree, "Proxyware", cfg)
	c.title.SetFontSize(16)
	c.title.SetColor(textMain)
	c.stateText = widget.NewText(tree, "", cfg)
	c.stateText.SetColor(greenClr)
	c.statusText = widget.NewText(tree, "", cfg)
	c.statusText.SetColor(textMuted)
	c.metaText = widget.NewText(tree, "", cfg)
	c.metaText.SetColor(textMain)
	c.metricsText = widget.NewText(tree, "", cfg)
	c.metricsText.SetColor(textMuted)
	c.hintText = widget.NewText(tree, "", cfg)
	c.hintText.SetColor(textMuted)

	c.sidebarTitle = widget.NewText(tree, "Favorites", cfg)
	c.sidebarTitle.SetColor(textMain)
	c.sidebarSaved = widget.NewText(tree, "Saved", cfg)
	c.sidebarSaved.SetColor(textMuted)
	// Favorites rows are Proxyman-style source-list items: text-only,
	// left-aligned, 24pt tall. Bounded push buttons with 16pt label insets
	// made a three-row nav read like a settings form.
	for _, row := range []struct {
		btn   **widget.Button
		label string
	}{
		{&c.sidebarAll, "All"}, {&c.sidebarPin, "Pin"}, {&c.sidebarDomains, "Domains"},
	} {
		b := widget.NewButton(tree, row.label, cfg)
		b.SetVariant(widget.ButtonText)
		b.SetAlign(widget.ButtonAlignLeft)
		*row.btn = b
	}
	c.sidebarAll.OnClick(func() { c.setQuick("") })
	c.sidebarPin.OnClick(func() { c.setQuery("is:pinned") })
	c.sidebarDomains.OnClick(func() { c.setView("hosts") })
	c.reqTabsText = widget.NewText(tree, "Header   Query   Body   Raw   Summary   +", cfg)
	c.reqTabsText.SetColor(textMuted)
	c.respTabsText = widget.NewText(tree, "Header   Body   Raw   Treeview   +", cfg)
	c.respTabsText.SetColor(textMuted)

	c.toggleBtn = widget.NewButton(tree, "暂停抓包", cfg)
	c.clearBtn = widget.NewButton(tree, "清空", cfg)
	c.testBtn = widget.NewButton(tree, "自测请求", cfg)
	c.reqTab = widget.NewButton(tree, "Request", cfg)
	c.respTab = widget.NewButton(tree, "Response", cfg)
	c.filterAll = widget.NewButton(tree, "全部", cfg)
	c.filterErr = widget.NewButton(tree, "仅错误", cfg)
	c.filterTun = widget.NewButton(tree, "隧道", cfg)
	c.replayBtn = widget.NewButton(tree, "重放", cfg)
	c.exportBtn = widget.NewButton(tree, "导出", cfg)
	c.search = widget.NewInput(tree, cfg)
	// Keep this short: at 2x DPI the 244pt input clips a longer placeholder.
	c.search.SetPlaceholder("status:4 body:hi")
	c.search.SetClearable(true)

	// Both inspector surfaces come from <plaintextview> / <hexview> in
	// frameHTML. bytes-per-row="8" and editable are declared as attributes:
	// at 2x DPI the inspector is ~500pt wide and 16 columns would clip the
	// ASCII half. Only the data-change wiring still needs Go.
	c.textView = f.text
	c.hexView = f.hex
	c.hexView.OnDataChange(func(b []byte) {
		c.rememberEdit(b)
	})
	// Install the highlighter once. It reads the controller's current JSON
	// state, so switching sessions never needs another SetHighlighter call.
	c.textView.SetHighlighter(c.highlightLine)

	// Replay editor. It is one of the inspector views: the others show a
	// captured request/response or an aggregate view of all sessions.
	newLabel := func(s string) *widget.Text {
		lab := widget.NewText(tree, s, cfg)
		lab.SetFontSize(12)
		lab.SetColor(textMuted)
		return lab
	}
	c.rpLabels = []*widget.Text{
		newLabel("会话"), newLabel("方法"), newLabel("URL"),
		newLabel("请求头 · 每行 Key: Value"), newLabel("请求体"),
		newLabel("次数"), newLabel("间隔"), newLabel("并发"),
	}
	c.rpID = widget.NewInput(tree, cfg)
	c.rpID.SetPlaceholder("会话 #ID")
	c.rpMethod = widget.NewInput(tree, cfg)
	c.rpMethod.SetPlaceholder("GET")
	c.rpURL = widget.NewInput(tree, cfg)
	c.rpURL.SetPlaceholder("http://host/path")
	c.rpHeaders = widget.NewTextArea(tree, cfg)
	c.rpHeaders.SetPlaceholder("每行一个请求头，例如 Content-Type: application/json")
	c.rpBody = widget.NewTextArea(tree, cfg)
	c.rpBody.SetPlaceholder("请求体（留空表示无 body）")
	c.rpLoad = widget.NewButton(tree, "载入", cfg)
	c.rpSend = widget.NewButton(tree, "发送", cfg)
	c.rpReset = widget.NewButton(tree, "重置", cfg)
	// Placeholders are hints for the default/unit, not labels: the row has
	// dedicated labels. At 2x DPI the shaper measures glyph advances in
	// physical pixels, so a two-glyph CJK placeholder gets clipped into an
	// ellipsis inside a 52pt field.
	c.rpCount = widget.NewInput(tree, cfg)
	c.rpCount.SetPlaceholder("1")
	c.rpInterval = widget.NewInput(tree, cfg)
	c.rpInterval.SetPlaceholder("ms")
	c.rpConcurrency = widget.NewInput(tree, cfg)
	c.rpConcurrency.SetPlaceholder("1")
	c.rpBatch = widget.NewButton(tree, "批量发送", cfg)
	c.rpNew = widget.NewButton(tree, "新建", cfg)
	c.rpInfo = newLabel("输入 #ID 载入指定请求，或点击左侧列表")
	for _, lab := range c.rpLabels {
		c.replayWidgets = append(c.replayWidgets, lab)
	}
	c.replayWidgets = append(c.replayWidgets,
		c.rpID, c.rpMethod, c.rpURL, c.rpHeaders, c.rpBody,
		c.rpLoad, c.rpSend, c.rpReset, c.rpInfo,
		c.rpCount, c.rpInterval, c.rpConcurrency, c.rpBatch, c.rpNew,
	)

	// The session list is a strict Proxyman reproduction: 13 columns, a 31pt
	// status gutter, 28pt rows, a 32pt header and pill/decoration painting.
	// Table hands "column width - 2*SpaceMD" to the shaper as MaxWidth, but
	// glyph advances are physical pixels on a 2x framebuffer, so the list
	// gets its own tight-padding Config copy while every other widget keeps
	// the shared Config.
	tableCfg := *cfg
	tableCfg.FontSize = 7.5
	tableCfg.FontSizeSm = 7
	tableCfg.BgColor = listCanvasBg
	tableCfg.TextColor = listRowText
	tableCfg.TextSecondaryColor = listHeaderText
	c.table = widget.NewTable(tree, listColumns(), &tableCfg)
	c.table.SetRowHeight(listRowH)
	c.table.SetHeaderHeight(listHeaderH)
	c.table.SetGutterWidth(listGutterW)
	c.table.SetCellInset(listCellInset)
	c.table.SetChrome(listChrome)
	c.table.SetColumnDividers(true)
	c.table.SetRowDividers(false)
	c.table.SetSortIndicator(true)
	c.table.SetSort("id", false)
	c.table.SetStyler(c.listStyler())
	c.table.SetStripe(true)
	c.table.SetBordered(false)
	c.table.SetHover(true)

	for _, w := range []widget.Widget{
		c.title, c.stateText, c.toggleBtn, c.clearBtn, c.testBtn, c.search,
		c.filterAll, c.filterErr, c.filterTun, c.replayBtn, c.exportBtn, c.hintText,
		c.table, c.reqTab, c.respTab,
		c.metaText, c.metricsText, c.textView, c.hexView, c.statusText,
		c.sidebarTitle, c.sidebarSaved, c.sidebarAll, c.sidebarPin, c.sidebarDomains,
		c.reqTabsText, c.respTabsText,
	} {
		absolute(w)
		parent.AppendChild(w)
	}
	for _, w := range c.replayWidgets {
		absolute(w)
		parent.AppendChild(w)
	}

	c.initExtras(parent)
	// Chrome widgets participate in the same real-frame width guards as the
	// feature widgets, so a long sidebar label cannot silently clip.
	c.ex.all = append(c.ex.all, c.sidebarTitle, c.sidebarSaved,
		c.sidebarAll, c.sidebarPin, c.sidebarDomains, c.reqTabsText, c.respTabsText)
	c.applyChromeTypography()
	c.wire()
	c.updateTabs()
	c.refresh()
	return c
}

func (c *Controller) wire() {
	c.table.OnRowClick(func(ctx widget.RowEventContext) {
		if ctx.RowIndex < 0 || ctx.RowIndex >= len(c.visible) {
			return
		}
		c.selected = c.visible[ctx.RowIndex]
		c.loadedKey = ""
		c.updateDetail()
		c.updateStatus()
		// Clicking a row is another way to specify a request: keep the editor
		// in sync with the selection instead of replaying a stale #ID.
		if c.view == "replay" {
			c.LoadReplayRecord(c.records[c.selected])
		}
		c.tree.MarkDirty(c.tree.Root())
	})

	// HexView/PlainTextView register their own wheel handlers; the Table has
	// none, so drive its virtual scroll ourselves. Positive dy moves toward
	// later rows, the same convention the two new library views use.
	c.tree.AddHandler(c.table.ElementID(), event.MouseWheel, func(e *event.Event) {
		c.scrollY += e.WheelDY * 40
		maxScroll := float32(0)
		if n := len(c.visible); n > 1 {
			maxScroll = float32(n-1) * c.tableRowH
		}
		if c.scrollY < 0 {
			c.scrollY = 0
		}
		if c.scrollY > maxScroll {
			c.scrollY = maxScroll
		}
		c.table.SetScrollY(c.scrollY)
		c.tree.MarkDirty(c.tree.Root())
	})

	c.search.OnChange(func(v string) {
		c.query = v
		c.refresh()
	})

	c.toggleBtn.OnClick(func() {
		c.syncServeError()
		if c.serveErrText != "" {
			// Start() clears the recorded failure once it binds again.
			if err := c.proxy.Start(); err != nil {
				c.postMessage("重启失败：" + err.Error())
			} else {
				c.postMessage("抓包已恢复")
			}
		} else if c.proxy.Running() {
			_ = c.proxy.Stop()
			c.postMessage("抓包已暂停")
		} else if err := c.proxy.Start(); err != nil {
			c.postMessage("启动失败：" + err.Error())
		} else {
			c.postMessage("抓包已恢复")
		}
		c.syncProxyState()
		c.updateState()
		c.updateStatus()
		c.tree.MarkDirty(c.tree.Root())
	})

	c.clearBtn.OnClick(func() {
		removed := c.store.Clear()
		c.selected = -1
		c.scrollY = 0
		c.edited = make(map[string][]byte)
		c.loadedKey = ""
		c.table.SetScrollY(0)
		if kept := c.store.PinnedCount(); kept > 0 {
			c.postMessage(fmt.Sprintf("已清空 %d 条会话 · 保留 %d 条置顶", removed, kept))
		} else {
			c.postMessage("已清空会话")
		}
		c.refresh()
	})

	c.testBtn.OnClick(func() { c.RunSelfTest() })
	c.replayBtn.OnClick(func() { c.RunReplay() })
	c.exportBtn.OnClick(func() { c.RunExport() })

	c.reqTab.OnClick(func() { c.setMode("request") })
	c.respTab.OnClick(func() { c.setMode("response") })
	c.rpLoad.OnClick(func() { c.LoadReplayFromInput() })
	c.rpID.OnEnter(func(string) { c.LoadReplayFromInput() })
	c.rpSend.OnClick(func() { c.RunReplayCustom() })
	c.rpReset.OnClick(func() { c.ResetReplayEditor() })
	c.rpBatch.OnClick(func() { c.RunReplayBatch() })
	c.rpNew.OnClick(func() { c.NewRequest() })

	c.filterAll.OnClick(func() { c.setQuick("") })
	c.filterErr.OnClick(func() { c.setQuick("error") })
	c.filterTun.OnClick(func() { c.setQuick("tunnel") })
	c.updateState()
}

func (c *Controller) setMode(m string) {
	if c.mode == m {
		return
	}
	c.mode = m
	c.loadedKey = ""
	c.updateTabs()
	c.updateDetail()
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) setView(v string) {
	if c.view == v {
		return
	}
	c.view = v
	c.loadedKey = ""
	// JSON editors are modes of a single view, not views of their own. Any
	// view switch must close both, including paused -> rules.
	c.cancelEditor()
	c.updateTabs()
	c.updateDetail()
	// updateDetail loads the Text/Hex content, so the find bar can only be
	// re-applied afterwards: running it first would search a stale buffer
	// and SetData/SetText would immediately discard the highlights.
	c.syncFindForView()
	c.refreshExtras()
	// Opening the editor for the first time should not show an empty form:
	// prefill it from the selected request, which the user can then specify.
	if v == "replay" && strings.TrimSpace(c.rpURL.Value()) == "" &&
		c.selected >= 0 && c.selected < len(c.records) {
		c.LoadReplayRecord(c.records[c.selected])
	}
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) setQuick(q string) {
	if c.quick == q {
		return
	}
	c.quick = q
	c.scrollY = 0
	c.table.SetScrollY(0)
	c.updateTabs()
	c.refresh()
}

// setQuery installs a structured filter from a GUI action. Input.SetValue
// does not emit OnChange, so the controller state must be updated explicitly
// and the tree marked dirty together with the widget.
func (c *Controller) setQuery(q string) {
	c.query = q
	c.search.SetValue(q)
	c.scrollY = 0
	c.table.SetScrollY(0)
	c.refresh()
}

func (c *Controller) postMessage(msg string) {
	select {
	case c.messages <- msg:
	default:
	}
}

// RunSelfTest exercises the real proxy pipeline in a goroutine and reports
// the outcome through a channel drained on the GUI thread.
func (c *Controller) RunSelfTest() {
	if !c.proxy.Running() {
		c.postMessage("请先在工具栏启动抓包")
		return
	}
	c.postMessage("正在通过代理发送自测请求…")
	go func() {
		if err := c.proxy.SelfTest(); err != nil {
			c.postMessage("自测失败：" + err.Error())
			return
		}
		c.postMessage("自测完成：7 个请求已真实经过代理")
	}()
}

// RunReplay re-sends the selected request with the bytes currently shown in
// the Hex/Text inspector. Edits made in HexView are therefore actionable.
func (c *Controller) RunReplay() {
	if c.selected < 0 || c.selected >= len(c.records) {
		c.postMessage("请先选中一条会话再重放")
		return
	}
	rec := c.records[c.selected]
	if rec.Tunnel {
		c.postMessage("未解密的 CONNECT 隧道会话无法回放")
		return
	}
	body := c.currentBody(true)
	c.postMessage(fmt.Sprintf("正在重放 #%d …", rec.ID))
	go func() {
		id, err := c.proxy.Replay(rec, body)
		if err != nil {
			c.postMessage("重放失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("重放完成，已生成新会话 #%d", id))
	}()
}

// --- specified replay -----------------------------------------------------

func (c *Controller) selectedID() int {
	if c.selected >= 0 && c.selected < len(c.records) {
		return c.records[c.selected].ID
	}
	return 0
}

// ToggleSelectedPin protects the selected session from 清空 and eviction.
// The button label is refreshed with the rest of the stats view so its state
// never depends on a stale caption.
func (c *Controller) ToggleSelectedPin() {
	id := c.selectedID()
	if id == 0 {
		c.postMessage("请先选中一条会话再置顶")
		return
	}
	rec := c.records[c.selected]
	if !c.store.SetPinned(id, !rec.Pinned) {
		c.postMessage("会话已不存在")
		return
	}
	if rec.Pinned {
		c.postMessage(fmt.Sprintf("已取消置顶 #%d", id))
	} else {
		c.postMessage(fmt.Sprintf("已置顶 #%d · 清空时保留", id))
	}
	c.refresh()
}

// LoadReplayFromInput resolves the #ID typed by the user. An empty field falls
// back to the selected row, so the editor is usable without typing anything.
func (c *Controller) LoadReplayFromInput() {
	v := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(c.rpID.Value()), "#"))
	if v == "" {
		if c.selected < 0 || c.selected >= len(c.records) {
			c.postMessage("请输入会话 #ID，或先在左侧选中一条会话")
			return
		}
		c.LoadReplayRecord(c.records[c.selected])
		return
	}
	id, err := strconv.Atoi(v)
	if err != nil || id <= 0 {
		c.postMessage("会话 ID 必须是正整数，例如 3")
		return
	}
	r, ok := c.store.Get(id)
	if !ok {
		c.postMessage(fmt.Sprintf("找不到会话 #%d", id))
		return
	}
	c.LoadReplayRecord(r)
}

// LoadReplayRecord fills the editor from one stored request. It does not
// require that request to be the selected row: this is the "specify a request"
// entry point used by the #ID field and by clicking a table row.
func (c *Controller) LoadReplayRecord(r capture.Record) {
	if r.Tunnel {
		c.postMessage("未解密的 CONNECT 隧道会话无法回放")
		return
	}
	body := r.RawBody(true)
	// HexView edits win when the specified request is also the selected one.
	if r.ID == c.selectedID() {
		body = c.currentBody(true)
	}
	c.fillReplayEditor(capture.ReplaySpecFromRecord(r, body))
	// Both the toast and the status line truncate around 16 glyphs, so a
	// longer sentence would end mid-word in both places at once.
	c.postMessage(fmt.Sprintf("已载入 #%d · 可修改后发送", r.ID))
}

func (c *Controller) fillReplayEditor(spec capture.ReplaySpec) {
	c.rpFromID = spec.FromID
	if spec.FromID > 0 {
		c.rpID.SetValue(strconv.Itoa(spec.FromID))
		// Keep this short: the info line shares the row with the #ID field and
		// the load button, so a long caption gets clipped at 2x DPI.
		c.rpInfo.SetText(fmt.Sprintf("已载入 #%d · 可修改后发送", spec.FromID))
	} else {
		c.rpID.SetValue("")
		c.rpInfo.SetText("自定义请求 · 可修改后发送")
	}
	c.rpMethod.SetValue(spec.Method)
	c.rpURL.SetValue(spec.URL)
	c.rpHeaders.SetValue(formatReplayHeaders(spec.Headers))
	c.rpBody.SetValue(string(spec.Body))
	// The inspector header summarises the loaded spec; refresh it after the
	// form values changed rather than waiting for the next store notification.
	c.loadedKey = ""
	c.updateDetail()
	c.tree.MarkDirty(c.tree.Root())
}

// ResetReplayEditor discards unsent edits and restores the loaded request.
func (c *Controller) ResetReplayEditor() {
	if c.rpFromID > 0 {
		if r, ok := c.store.Get(c.rpFromID); ok {
			c.LoadReplayRecord(r)
			return
		}
	}
	if c.selected >= 0 && c.selected < len(c.records) {
		c.LoadReplayRecord(c.records[c.selected])
		return
	}
	c.fillReplayEditor(capture.ReplaySpec{Method: "GET"})
	c.postMessage("已清空回放编辑器")
}

// NewRequest is the Proxyman "Compose" entry: build a request from scratch
// instead of loading a captured session. ReplayCustom accepts a spec with no
// FromID, so the resulting session is recorded without a stale ReplayOf.
func (c *Controller) NewRequest() {
	c.fillReplayEditor(capture.ReplaySpec{Method: "GET"})
	c.rpInfo.SetText("新建请求 · 填写 URL 后发送")
	c.postMessage("已新建空白请求")
	c.tree.MarkDirty(c.tree.Root())
}

// ReplaySpecFromEditor parses the form. Errors are surfaced as status-bar
// messages; no session is created until the spec validates.
func (c *Controller) ReplaySpecFromEditor() (capture.ReplaySpec, error) {
	spec := capture.ReplaySpec{
		Method: strings.TrimSpace(c.rpMethod.Value()),
		URL:    strings.TrimSpace(c.rpURL.Value()),
		Body:   []byte(c.rpBody.Value()),
		FromID: c.rpFromID,
	}
	hs, err := parseReplayHeaders(c.rpHeaders.Value())
	if err != nil {
		return spec, err
	}
	spec.Headers = hs
	return spec, spec.Validate()
}

// RunReplayCustom sends the specified request and records it as a new session.
func (c *Controller) RunReplayCustom() {
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		c.postMessage("回放参数有误：" + err.Error())
		return
	}
	c.postMessage(fmt.Sprintf("正在发送指定请求 %s %s …", spec.Method, shorten(spec.URL, 46)))
	go func() {
		id, err := c.proxy.ReplayCustom(spec)
		if err != nil {
			c.postMessage("回放失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("回放完成，已生成新会话 #%d", id))
	}()
}

// ReplayBatchOptionsFromEditor parses the Advanced Repeat row. Empty fields
// mean "one sequential attempt", so the batch button is a safe superset of
// the single-send button. The kernel's Normalise owns the caps: a bad value
// is rejected on the GUI thread before any goroutine or network I/O starts.
func (c *Controller) ReplayBatchOptionsFromEditor() (capture.ReplayBatchOptions, error) {
	opt := capture.ReplayBatchOptions{}
	parse := func(value, label string, into *int) error {
		v := strings.TrimSpace(value)
		if v == "" {
			return nil
		}
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("%s必须是非负整数", label)
		}
		*into = n
		return nil
	}
	if err := parse(c.rpCount.Value(), "次数", &opt.Count); err != nil {
		return opt, err
	}
	var intervalMS int
	if err := parse(c.rpInterval.Value(), "间隔", &intervalMS); err != nil {
		return opt, err
	}
	opt.Interval = time.Duration(intervalMS) * time.Millisecond
	if err := parse(c.rpConcurrency.Value(), "并发", &opt.Concurrency); err != nil {
		return opt, err
	}
	if err := opt.Normalise(); err != nil {
		return opt, err
	}
	return opt, nil
}

// RunReplayBatch sends the specified request repeatedly, recording every
// attempt as its own replay session. Errors still leave the ERR sessions the
// kernel created, so the user can inspect exactly which attempt failed.
func (c *Controller) RunReplayBatch() {
	spec, err := c.ReplaySpecFromEditor()
	if err != nil {
		c.postMessage("回放参数有误：" + err.Error())
		return
	}
	opt, err := c.ReplayBatchOptionsFromEditor()
	if err != nil {
		c.postMessage("批量参数有误：" + err.Error())
		return
	}
	c.postMessage(fmt.Sprintf("正在批量发送 %d 次 …", opt.Count))
	go func() {
		ids, err := c.proxy.ReplayBatch(spec, opt)
		if err != nil {
			c.postMessage(fmt.Sprintf("批量回放 %d 条，部分失败", len(ids)))
			return
		}
		c.postMessage(fmt.Sprintf("批量回放 %d 条已完成", len(ids)))
	}()
}

func formatReplayHeaders(hs []capture.Header) string {
	lines := make([]string, 0, len(hs))
	for _, h := range hs {
		if strings.TrimSpace(h.Key) == "" {
			continue
		}
		lines = append(lines, h.Key+": "+h.Value)
	}
	return strings.Join(lines, "\n")
}

// parseReplayHeaders accepts one "Key: Value" per line. Blank lines and #
// comments are skipped so a captured block can be pasted in and annotated.
func parseReplayHeaders(s string) ([]capture.Header, error) {
	var out []capture.Header
	for i, raw := range strings.Split(s, "\n") {
		line := strings.TrimSpace(strings.TrimSuffix(raw, "\r"))
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			return nil, fmt.Errorf("请求头第 %d 行不是 Key: Value 格式", i+1)
		}
		out = append(out, capture.Header{
			Key:   strings.TrimSpace(line[:idx]),
			Value: strings.TrimSpace(line[idx+1:]),
		})
	}
	return out, nil
}

// RunExport writes the portable JSON session log. File work happens off the
// GUI thread; the result comes back through the message channel and a toast.
func (c *Controller) RunExport() {
	path := c.sessionFile
	go func() {
		n, err := c.store.ExportJSON(path)
		if err != nil {
			c.postMessage("导出失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("已导出 %d 条会话到 %s", n, path))
	}()
}

// RunExportHAR writes a HAR 1.2 log of every captured session.
func (c *Controller) RunExportHAR() {
	path := c.harFile
	go func() {
		n, err := c.store.ExportHAR(path)
		if err != nil {
			c.postMessage("导出 HAR 失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("已导出 HAR（%d 条会话）到 %s", n, path))
	}()
}

// RunExportPostman turns the captured sessions into an API document. The
// kernel owns the aggregation and redaction, so the GUI button and the CLI
// -postman flag produce the same collection for the same session log.
func (c *Controller) RunExportPostman() {
	path := c.postmanFile
	go func() {
		st, err := c.store.ExportPostman(path, capture.PostmanOptions{})
		if err != nil {
			c.postMessage("导出 Postman 集合失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("已导出 Postman 集合：%d 个接口 / %d 个分组 / %d 个响应示例（%s）",
			st.Items, st.Folders, st.Examples, path))
	}()
}

// SetPostmanFile points the document export button at a test-safe path.
func (c *Controller) SetPostmanFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.postmanFile = path
	}
}

func (c *Controller) PostmanFile() string { return c.postmanFile }

// RunImportJSON loads a session log written by RunExport (or auto-save).
// Imported records get fresh IDs; the store's Changed signal drives refresh.
func (c *Controller) RunImportJSON() {
	path := c.sessionFile
	go func() {
		n, err := c.store.ImportJSON(path)
		if err != nil {
			c.postMessage("导入失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("已导入 %d 条会话（%s）", n, path))
	}()
}

// deleteFiltered exposes Store.DeleteMatching's intent through the GUI's
// *actual* visible set. The kernel's Filter only knows field/range
// constraints; the GUI also applies the quick error/tunnel buttons, the
// hosts-tree selection and the slider ranges. Calling DeleteMatching with
// currentFilter() would delete sessions the operator never saw selected.
func (c *Controller) deleteFiltered() {
	hasFilter := strings.TrimSpace(c.query) != "" || c.currentFilter().IsStructured() ||
		c.quick != "" || c.rangeFilterActive()
	if c.ex != nil && len(c.ex.hostFilters) > 0 {
		hasFilter = true
	}
	if !hasFilter {
		c.postMessage("请先输入筛选条件，再删除筛选结果")
		return
	}
	if len(c.visible) == 0 {
		c.postMessage("当前筛选没有匹配会话")
		return
	}
	ids := make([]int, 0, len(c.visible))
	for _, idx := range c.visible {
		ids = append(ids, c.records[idx].ID)
	}
	n := c.store.Delete(ids...)
	c.loadedKey = ""
	c.refresh()
	c.postMessage(fmt.Sprintf("已删除 %d 条筛选结果", n))
}

// CopyProxySetup is the GUI path to the kernel's read-only setup metadata.
// PACConfig and the CA install guide were only printed to stdout at startup,
// which is invisible when the app is launched without a terminal; the System
// proxy guide is copy-pasteable instructions and never executes anything.
func (c *Controller) CopyProxySetup() {
	var b strings.Builder
	b.WriteString("Proxyware · 代理 " + c.proxy.ListenAddr() + "\n")
	if cfg, ok := c.proxy.PACConfig(); ok {
		b.WriteString("\n" + capture.SystemProxyGuide(cfg))
	} else {
		b.WriteString("\nPAC 未启用\n")
	}
	onboard := c.proxy.OnboardingInfo()
	fmt.Fprintf(&b, "\n%s", capture.OnboardingGuide(onboard))
	if ca := c.proxy.CA(); ca != nil {
		b.WriteString("\n" + ca.InstallGuide())
	} else {
		b.WriteString("\nHTTPS 解密未启用；HTTPS 走 CONNECT 隧道透传。\n")
	}
	allow, bypass := c.proxy.MITMHosts()
	spool := c.proxy.SpoolDir()
	if spool == "" {
		spool = "未开启"
	}
	fmt.Fprintf(&b, "\n断点等待 %s · 完整响应体落盘 %s\n解密范围 允许 %v · 绕过 %v\n",
		c.proxy.Breakpoints.Timeout(), spool, allow, bypass)
	savePath := c.store.AutoSavePath()
	if savePath == "" {
		savePath = "未开启"
	}
	fmt.Fprintf(&b, "自动保存 %s · 已写入 %d 次\n", savePath, c.store.AutoSaveWrites())
	if c.controlAPI != "" {
		fmt.Fprintf(&b, "控制 API：http://%s/api/capabilities（本机 REST / MCP 能力表）\n", c.controlAPI)
	} else {
		b.WriteString("控制 API：未启用（加 -api-addr 或 -mcp）\n")
	}
	c.copyText(b.String(), "代理 / CA 信息")
}

// reportAction is the shared off-thread shape of the report buttons. Exports
// and imports touch the disk, so they must never stall the layout frame; the
// Store's Changed signal and the message channel bring results back.
func (c *Controller) reportAction(prefix string, fn func() (int, error), noun string) {
	go func() {
		n, err := fn()
		if err != nil {
			c.postMessage(prefix + "失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("%s（%d 条%s）", prefix, n, noun))
	}()
}

// RunExportCSV / RunExportMarkdown expose the two report writers that the CLI
// -report-* flags already use, so the GUI can produce the same deliverables.
func (c *Controller) RunExportCSV() {
	path := c.csvFile
	c.reportAction("已导出 CSV 到 "+path, func() (int, error) {
		return c.store.ExportCSV(path)
	}, "会话")
}

func (c *Controller) RunExportMarkdown() {
	path := c.reportFile
	c.reportAction("已导出报告到 "+path, func() (int, error) {
		return c.store.ExportMarkdown(path)
	}, "会话")
}

// RunImportHAR closes the loop with "导出 HAR（全部）": a HAR file produced
// here or by another tool can be loaded back into the same session list.
func (c *Controller) RunImportHAR() {
	path := c.harFile
	c.reportAction("已导入 HAR", func() (int, error) {
		return c.store.ImportHAR(path)
	}, "会话")
}

// autoSaveEnabled reads the kernel's own persistence state. A mirrored bool
// on the Controller could silently disagree after CLI wiring, tests or a
// Store re-point, leaving the status line and the menu label wrong.
func (c *Controller) autoSaveEnabled() bool { return c.store.AutoSavePath() != "" }

// ToggleAutoSave persists every subsequent capture to sessionFile.
func (c *Controller) ToggleAutoSave() {
	if c.autoSaveEnabled() {
		c.store.DisableAutoSave()
		c.postMessage("自动保存已关闭")
	} else {
		if err := c.store.EnableAutoSave(c.sessionFile); err != nil {
			c.postMessage("开启自动保存失败：" + err.Error())
			return
		}
		c.postMessage("自动保存已开启 · " + c.sessionFile)
	}
	c.updateStatus()
	if c.ex != nil {
		c.buildContextMenu()
	}
	c.tree.MarkDirty(c.tree.Root())
}

// SetSessionFile points every JSON file action at one path. If auto-save is
// already running it is re-pointed too, so the CLI flag and the GUI menu can
// never write two different logs at once.
func (c *Controller) SetSessionFile(path string) {
	if strings.TrimSpace(path) == "" {
		return
	}
	c.sessionFile = path
	if c.autoSaveEnabled() {
		_ = c.store.EnableAutoSave(path)
	}
	c.updateStatus()
}

// SetCurlFile overrides the destination of "导出选中会话".
func (c *Controller) SetCurlFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.curlFile = path
	}
}

// The report buttons share the same overridable-path pattern as the other
// file actions so tests never write into the working tree.
func (c *Controller) SetHARFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.harFile = path
	}
}
func (c *Controller) SetCSVFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.csvFile = path
	}
}
func (c *Controller) SetReportFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.reportFile = path
	}
}

// SetConfigFile points the preset export/import buttons at a test-safe path.
func (c *Controller) SetConfigFile(path string) {
	if strings.TrimSpace(path) != "" {
		c.configFile = path
	}
}

// ConfigFile returns the preset path currently used by file actions.
func (c *Controller) ConfigFile() string { return c.configFile }

// SessionFile returns the JSON log path currently used by file actions.
func (c *Controller) SessionFile() string { return c.sessionFile }

// SetCADir points the GUI's runtime MITM toggle at the same CA directory the
// CLI -mitm path uses. An empty path falls back to the user config directory.
func (c *Controller) SetCADir(path string) {
	if strings.TrimSpace(path) != "" {
		c.caDir = path
		return
	}
	if dir, err := os.UserConfigDir(); err == nil {
		c.caDir = filepath.Join(dir, "proxyware", "ca")
	} else {
		c.caDir = ".proxyware-ca"
	}
}

// SetControlAPI records the optional loopback control plane address so the
// copied setup text tells the operator where the REST capability list lives.
func (c *Controller) SetControlAPI(addr string) {
	c.controlAPI = strings.TrimSpace(addr)
}

// SetAutoSaveEnabled reconciles the GUI with a Store configured by CLI flags.
// The kernel remains the single source of truth; this never writes a second
// copy of the state.
func (c *Controller) SetAutoSaveEnabled(v bool) {
	if v && !c.autoSaveEnabled() {
		if err := c.store.EnableAutoSave(c.sessionFile); err != nil {
			c.postMessage("开启自动保存失败：" + err.Error())
		}
	} else if !v && c.autoSaveEnabled() {
		c.store.DisableAutoSave()
	}
	if c.ex != nil {
		c.buildContextMenu()
	}
	c.updateStatus()
}

// Layout is installed as App.SetOnLayout. It drains store notifications on
// the GUI thread and then positions every widget for the current window size.
func (c *Controller) Layout(tree *core.Tree, _ widget.Widget, w, h float32) {
	changed := false
	for {
		select {
		case <-c.store.Changed():
			changed = true
		case msg := <-c.messages:
			c.message = msg
			c.showToast(msg)
			changed = true
		case <-c.proxy.Breakpoints.Changes():
			// A paused exchange does not touch the Store, so without this
			// drain the GUI would not notice it until the next capture.
			changed = true
			c.loadedKey = ""
		default:
			goto drained
		}
	}
drained:
	// A dead listener produces no notification, so the only reliable place to
	// notice it is this per-frame hook.
	if c.syncProxyState() {
		c.updateState()
		c.updateStatus()
		changed = true
	}
	if changed {
		c.refresh()
		tree.MarkDirty(tree.Root())
	}
	c.place(w, h)
	// Replay-editor fields are edited directly in the widgets; no store
	// notification fires for a keystroke. Re-evaluating the (cheap) detail
	// key each frame keeps the inspector header in sync with the form.
	c.updateDetail()
}

// place is a two-stage layout. CSSLayoutCache first computes the declarative
// frame (toolbar / body split / detail / status) from frameHTML; the second
// pass assigns exact bounds to the controls a flex flow cannot express —
// virtualised views, floating overlays and the replay form. This is the same
// PostLayout pattern the UI library's cmd/game uses for its window manager.
func (c *Controller) place(w, h float32) {
	ratio := float32(0.48)
	if c.ex != nil {
		ratio = c.ex.splitRatio
	}
	if c.frame != nil {
		c.frame.layout(c.tree, c.root, w, h, c.cfg, ratio)
	}
	m := c.frame.metrics(w, h)
	bodyTop, bodyH := m.bodyTop, m.bodyH
	statusTop, statusH := m.statusTop, m.statusH
	listX, listY, listH := m.formX, m.listY, m.listH
	dx, dw := m.formX, m.formW
	detailY, detailH := m.formY, m.formH
	paneW := (dw - 1) / 2
	respX := dx + paneW + 1
	split := c.splitPanesActive()

	c.set(c.root, 0, 0, w, h)
	// toolbarBg / detailBg / statusBg are CSS-owned; the hairlines are
	// programmatic overlays aligned to the CSS-computed region edges.
	c.set(c.divider, 0, bodyTop-1, w, 1)
	c.set(c.sideDivider, m.sidebarW-1, bodyTop, 1, bodyH)
	// Tool views and the replay form reclaim the whole main column; the
	// Favorites sidebar stays put, but the session table gives way so a
	// dense view (Stats' five button rows) has the height it was built for.
	extrasY, extrasH := detailY, detailH
	if !split {
		extrasY = m.bodyTop + paneTabH
		extrasH = m.bodyTop + m.bodyH - extrasY
		c.set(c.table, 0, 0, 0, 0)
		c.set(c.listDivider, 0, 0, 0, 0)
	} else {
		c.set(c.table, listX, listY, m.leftW, listH)
		c.set(c.listDivider, listX, listY+listH-1, w-listX, 1)
	}
	if split {
		// A divider that starts in the tab strip runs straight through the
		// find input and the pane labels. Keep it strictly inside the panes.
		c.set(c.paneDivider, respX-1, detailY, 1, detailH)
	} else {
		c.set(c.paneDivider, 0, 0, 0, 0)
	}
	// The tab strip needs its own full-width hairline: Tabs only underlines
	// its active header, so without this the strip ends in a floating corner
	// where the find bar begins.
	c.set(c.stripDivider, dx, detailY-1, dw, 1)

	const (
		searchW  = 200.0
		testW    = 96.0
		clearW   = 72.0
		toggleW  = 96.0
		btnH     = 26.0
		gap      = 6.0
		padRight = 12.0
	)
	x := w - padRight - searchW
	c.set(c.search, x, 5, searchW, btnH)
	x -= gap + testW
	c.set(c.testBtn, x, 5, testW, btnH)
	x -= gap + clearW
	c.set(c.clearBtn, x, 5, clearW, btnH)
	x -= gap + toggleW
	c.set(c.toggleBtn, x, 5, toggleW, btnH)

	c.set(c.title, 12, 6, 120, 24)
	// Proxyman puts the listening badge in the middle of the window bar.
	// On narrow windows the fixed 180pt minimum used to run straight over
	// the 暂停抓包 / 清空 buttons; use only the gap that really exists and
	// clip the caption to its measured pixel budget.
	stateX := w * 0.34
	stateW := x - stateX - 12
	if stateW < 120 {
		stateW = 0
	}
	c.set(c.stateText, stateX, 8, stateW, 22)
	c.clipLabel(c.stateText, c.stateText.FontSize())

	// Second toolbar row: quick filters on the left, view/range/action
	// controls on the right. The 248pt boundary matches computeRangeGeom.
	row2Y := toolbarRow
	// Leave 2pt of clear space above the toolbar hairline; at 2x DPI a
	// button whose bottom border lands on the divider reads as a clipped
	// rounded corner instead of a complete outline.
	const row2H = 22.0
	c.set(c.filterAll, 12, row2Y+2, 56, row2H)
	c.set(c.filterErr, 74, row2Y+2, 72, row2H)
	c.set(c.filterTun, 152, row2Y+2, 56, row2H)
	rx := w - padRight - 80
	c.set(c.exportBtn, rx, row2Y+2, 80, row2H)
	rx -= gap + 80
	c.set(c.replayBtn, rx, row2Y+2, 80, row2H)
	hintW := c.placeRanges(rx, row2Y)
	if hintW < 120 {
		hintW = 0
	}
	c.set(c.hintText, 248, row2Y+4, hintW, 22)
	c.clipHint()

	// Favorites sidebar, spanning the whole body like Proxyman's source
	// list: 12pt content inset, 20pt section captions and a 24pt row on a
	// 28pt (24 + 4) rhythm. The button bounds reach the panel edges so a
	// hover highlight spans the list; SetLabelInset(chromeInset) puts their
	// captions on exactly the same x as the two Text captions above.
	const sideStep = ctlRegular + space1
	sideX, sideW := chromeInset, m.sidebarW-2*chromeInset
	c.set(c.sidebarTitle, sideX, bodyTop+space3, sideW, ctlSmall)
	c.set(c.sidebarSaved, sideX, bodyTop+space3+ctlSmall+space2, sideW, ctlSmall)
	sideRow0 := bodyTop + space3 + 2*ctlSmall + space2 + space2
	for i, b := range []*widget.Button{c.sidebarAll, c.sidebarPin, c.sidebarDomains} {
		c.set(b, 0, sideRow0+float32(i)*sideStep, m.sidebarW, ctlRegular)
	}

	c.set(c.statusText, 12, statusTop+4, w-24, statusH-8)

	// Pane tab strips. The shared view tabs occupy the strip above the
	// inspector; the two pane labels and their header hints sit on the first
	// row of the Request / Response panes.
	if split {
		// Tabs draws its active underline 2pt above the strip bottom, so the
		// pane labels start 4pt lower to keep the blue rule off their caps.
		// 12pt inset keeps both rounded tab buttons off the vertical pane
		// divider and off the left edge of the main column; the hint rows
		// end 12pt before the right divider too, instead of running right up
		// to it. One 4pt gap between the three bands of the header, on the
		// same rhythm as the 4pt spacing scale.
		const inset = chromeInset
		c.set(c.respTab, respX+inset, detailY+space1, 104, ctlRegular)
		c.set(c.respTabsText, respX+inset+104+space3, detailY+space1+2,
			paneW-inset-104-space3-inset, ctlSmall)
		c.set(c.metaText, respX+inset, detailY+space6+space2, paneW-2*inset, ctlSmall)
		c.set(c.metricsText, respX+inset, detailY+space8+ctlSmall+space1, paneW-2*inset, ctlSmall)
		c.set(c.reqTab, dx+inset, detailY+space1, 92, ctlRegular)
		c.set(c.reqTabsText, dx+inset+92+space3, detailY+space1+2,
			paneW-inset-92-space3-inset, ctlSmall)
		c.fitTabsHints()
	} else {
		for _, wgt := range []widget.Widget{c.reqTab, c.respTab,
			c.reqTabsText, c.respTabsText, c.metaText, c.metricsText} {
			c.set(wgt, 0, 0, 0, 0)
		}
	}

	// The structured key/value panel sits at the bottom of the Response
	// pane; the Request pane gets its own Key/Value header table.
	descH := float32(0)
	if c.descVisible() && split {
		descH = descPanelH
	}
	inspectorX, inspectorW := dx, dw
	inspectorY := detailY
	if split {
		// 12pt of pane inset plus PlainTextView's own 8pt text pad gives
		// a 20pt content margin; the old 8 + 8 left body text visually
		// glued to the pane divider.
		inspectorX, inspectorW = respX+chromeInset, paneW-2*chromeInset
		inspectorY = detailY + paneHeaderH
	}
	contentH := detailY + detailH - inspectorY - descH
	if descH > 0 {
		contentH -= 8
	}
	if contentH < 80 {
		contentH, descH = detailY+detailH-inspectorY, 0
	}
	// Only the active inspector gets real bounds; the other one returns early
	// from Draw because Bounds().IsEmpty().
	switch c.view {
	case "hex":
		c.set(c.hexView, inspectorX, inspectorY, inspectorW, contentH)
		c.set(c.textView, 0, 0, 0, 0)
	case "replay":
		c.set(c.hexView, 0, 0, 0, 0)
		c.set(c.textView, 0, 0, 0, 0)
		// The bottom-right 320pt is the toast gutter; the replay form
		// stops before it so a transient notification cannot cover a
		// field the operator is editing.
		c.placeReplay(dx, extrasY, dw-320, extrasH)
	case "text":
		c.set(c.textView, inspectorX, inspectorY, inspectorW, contentH)
		c.set(c.hexView, 0, 0, 0, 0)
	default:
		// diff / stats / hosts own the detail rectangle themselves.
		c.set(c.textView, 0, 0, 0, 0)
		c.set(c.hexView, 0, 0, 0, 0)
	}
	if c.frame != nil && c.frame.desc != nil {
		if descH > 0 {
			c.set(c.frame.desc, inspectorX, detailY+detailH-descH, inspectorW, descH)
		} else {
			c.set(c.frame.desc, 0, 0, 0, 0)
		}
	}
	if c.frame != nil && c.frame.reqDesc != nil {
		if split {
			c.set(c.frame.reqDesc, dx+chromeInset, detailY+ctlRegular+chromeInset,
				paneW-2*chromeInset, detailH-ctlRegular-chromeInset)
		} else {
			c.set(c.frame.reqDesc, 0, 0, 0, 0)
		}
	}
	if c.view != "replay" {
		for _, w := range c.replayWidgets {
			c.set(w, 0, 0, 0, 0)
		}
	}
	if c.ex != nil {
		c.placeExtras(w, h, m.leftW, dx, dw, extrasY, extrasH, m)
	}
}

// splitPanesActive is true for the default Proxyman-style inspector, where
// Request and Response are shown side by side. Tool views and the replay
// form reclaim the whole inspector rectangle.
func (c *Controller) splitPanesActive() bool {
	return c.view == "text" || c.view == "hex"
}

// placeReplay lays out the editable request form inside the inspector pane.
// All of these widgets stay in the tree, so hiding them means zero bounds —
// their Draw() then returns before emitting any command.
func (c *Controller) placeReplay(dx, y, dw, h float32) {
	const (
		labelH = 20.0
		fieldH = 30.0
		rowGap = 38.0
	)
	bottom := y + h
	L := c.rpLabels

	c.set(L[0], dx, y+6, 44, labelH)
	c.set(c.rpID, dx+48, y, 84, fieldH)
	c.set(c.rpLoad, dx+140, y, 64, fieldH)
	c.set(c.rpInfo, dx+214, y+6, dw-214, labelH)

	// Advanced Repeat row: the three compact inputs plus the batch button
	// fit inside a 484pt inspector at 1280x800, leaving the hint text and
	// the header/body editors untouched.
	y += rowGap
	c.set(L[5], dx, y+6, 34, labelH)
	c.set(c.rpCount, dx+38, y, 56, fieldH)
	c.set(L[6], dx+102, y+6, 34, labelH)
	c.set(c.rpInterval, dx+140, y, 56, fieldH)
	c.set(L[7], dx+204, y+6, 34, labelH)
	c.set(c.rpConcurrency, dx+242, y, 56, fieldH)
	c.set(c.rpBatch, dx+308, y, 100, fieldH)
	c.set(c.rpNew, dx+412, y, 64, fieldH)

	y += rowGap
	c.set(L[1], dx, y+6, 40, labelH)
	c.set(c.rpMethod, dx+44, y, 96, fieldH)
	c.set(L[2], dx+150, y+6, 34, labelH)
	c.set(c.rpURL, dx+188, y, dw-188, fieldH)

	y += rowGap
	c.set(L[3], dx, y, dw, labelH)
	y += 24
	headersH := h * 0.26
	if headersH < 70 {
		headersH = 70
	}
	if headersH > 150 {
		headersH = 150
	}
	c.set(c.rpHeaders, dx, y, dw, headersH)
	y += headersH + 10
	c.set(L[4], dx, y, dw, labelH)
	y += 24
	bodyH := bottom - y - 40
	if bodyH < 50 {
		bodyH = 50
	}
	c.set(c.rpBody, dx, y, dw, bodyH)
	btnY := y + bodyH + 8
	c.set(c.rpSend, dx, btnY, 88, 30)
	c.set(c.rpReset, dx+96, btnY, 72, 30)
	// The info line shares its row with the #ID field and the load button;
	// on narrow windows the form is narrowed by the toast gutter too.
	c.clipLabel(c.rpInfo, c.rpInfo.FontSize())
}

func (c *Controller) set(w widget.Widget, x, y, width, height float32) {
	c.tree.SetLayout(w.ElementID(), core.LayoutResult{
		Bounds: uimath.NewRect(x, y, width, height),
	})
}

func (c *Controller) refresh() {
	// c.selected is an index into c.records, a snapshot. Its length and order
	// change on every capture, and MaxSessions evicts from the front, so the
	// same index would silently point at a different session. Remember the
	// stable record ID and resolve it again against the new snapshot.
	prevID := c.selectedID()
	c.records = c.store.Snapshot()
	// The comparison pins are stable IDs held in the GUI, but Delete/Clear,
	// MaxSessions eviction and replace-imports can remove their records in the
	// kernel. A stale pin renders an empty side with a dead #ID in the header
	// instead of the "pick a side" hint.
	if c.ex != nil && (c.ex.diffLeft != 0 || c.ex.diffRight != 0) {
		if c.indexOfID(c.ex.diffLeft) < 0 {
			c.ex.diffLeft = 0
			c.loadedKey = ""
		}
		if c.indexOfID(c.ex.diffRight) < 0 {
			c.ex.diffRight = 0
			c.loadedKey = ""
		}
	}
	// The replay editor remembers the session its form was loaded from.
	// ReplaySpec.FromID becomes Record.ReplayOf, so a deleted/evicted source
	// must not leave a dangling #ID in the new session's provenance. The
	// typed-in method/URL/headers/body are edits, not record state, and stay.
	if c.rpFromID > 0 && c.indexOfID(c.rpFromID) < 0 {
		c.rpFromID = 0
		c.rpID.SetValue("")
		c.rpInfo.SetText("来源会话已移除 · 自定义请求")
		c.loadedKey = ""
	}
	// A session deleted, cleared or evicted by MaxSessions also loses its
	// spool file and its Hex edits. Both caches must follow the kernel's
	// record set, or the GUI keeps full body bytes for dead sessions forever
	// (IDs are monotonic, so stale entries never collide — they just leak).
	if len(c.spoolBodies) > 0 || len(c.edited) > 0 {
		live := make(map[int]bool, len(c.records))
		for i := range c.records {
			live[c.records[i].ID] = true
		}
		for id := range c.spoolBodies {
			if !live[id] {
				delete(c.spoolBodies, id)
				c.loadedKey = ""
			}
		}
		for key := range c.edited {
			id, err := strconv.Atoi(strings.SplitN(key, "|", 2)[0])
			if err != nil || !live[id] {
				delete(c.edited, key)
			}
		}
	}
	c.visible = c.visible[:0]
	// The search box speaks the structured query language of capture.Filter
	// (status:, method:, host:, body:, id:, ...). Plain text still works: it
	// becomes the filter's free-text constraint.
	filter := c.currentFilter()
	for i := range c.records {
		r := &c.records[i]
		if !filter.Match(r) || !c.matchesQuick(r) {
			continue
		}
		if c.ex != nil && len(c.ex.hostFilters) > 0 && !c.ex.hostFilters[r.Host] {
			continue
		}
		c.visible = append(c.visible, i)
	}
	for i, j := 0, len(c.visible)-1; i < j; i, j = i+1, j-1 {
		c.visible[i], c.visible[j] = c.visible[j], c.visible[i]
	}
	c.sortVisible()

	// Keep exactly one cell per declared column: Table silently drops any
	// surplus cell, so a mismatch here would shift the visible columns.
	rows := make([][]string, 0, len(c.visible))
	for _, idx := range c.visible {
		rows = append(rows, c.listRow(&c.records[idx]))
	}
	c.table.SetRows(rows)

	// Resolve the remembered selection by ID, then make sure it is still
	// visible. A filter can hide the row the inspector is showing, and a
	// MaxSessions eviction can remove it outright; in both cases follow the
	// first visible row (or clear the selection when nothing matches).
	wanted := c.indexOfID(prevID)
	inVisible := false
	if wanted >= 0 {
		for _, idx := range c.visible {
			if idx == wanted {
				inVisible = true
				break
			}
		}
	}
	if inVisible {
		c.selected = wanted
	} else {
		if len(c.visible) > 0 {
			c.selected = c.visible[0]
		} else {
			c.selected = -1
		}
		c.loadedKey = ""
	}
	// The Table keeps its own highlight set. Whenever the controller is in
	// single-selection mode, that set must describe the same row as the
	// inspector — otherwise filtering leaves the list highlighting a row that
	// the detail pane no longer shows. A user's multi-selection is left alone.
	if len(c.table.SelectedRows()) <= 1 {
		c.syncTableSelection()
	}
	c.updateDetail()
	c.refreshExtras()
	c.updateState()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}

// syncTableSelection aligns the Table highlight with the inspector selection.
// c.selected indexes c.records while the Table indexes its own (filtered,
// sorted, newest-first) row list, so the two need an explicit translation.
// selectRecordIndex is the single entry point for "the inspector now shows
// this record", used by the host tree and the context menu as well as the
// table. It keeps the Table highlight from disagreeing with the detail pane.
func (c *Controller) selectRecordIndex(i int) {
	if i < 0 || i >= len(c.records) {
		return
	}
	c.selected = i
	c.loadedKey = ""
	if len(c.table.SelectedRows()) <= 1 {
		c.syncTableSelection()
	}
	c.updateDetail()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) syncTableSelection() {
	for ri, idx := range c.visible {
		if idx == c.selected {
			c.table.SetSelectedRows([]int{ri})
			return
		}
	}
	c.table.ClearSelection()
}

func (c *Controller) matchesQuick(r *capture.Record) bool {
	switch c.quick {
	case "error":
		return r.Err != "" || strings.HasPrefix(r.Status, "4") || strings.HasPrefix(r.Status, "5")
	case "tunnel":
		return r.Tunnel
	default:
		return true
	}
}

func (c *Controller) updateTabs() {
	active, inactive := widget.ButtonBase, widget.ButtonOutline
	c.reqTab.SetVariant(inactive)
	c.respTab.SetVariant(inactive)
	if c.mode == "request" {
		c.reqTab.SetVariant(active)
	} else {
		c.respTab.SetVariant(active)
	}
	if c.ex != nil {
		c.ex.viewTabs.SetValue(c.view)
	}
	c.filterAll.SetVariant(inactive)
	c.filterErr.SetVariant(inactive)
	c.filterTun.SetVariant(inactive)
	switch c.quick {
	case "error":
		c.filterErr.SetVariant(active)
	case "tunnel":
		c.filterTun.SetVariant(active)
	default:
		c.filterAll.SetVariant(active)
	}
	// The second toolbar row now also hosts the two range sliders, so the
	// hint has roughly a third of the window width. Keep the shortcuts and the
	// new range syntax, drop the prose that would be clipped at 2x DPI.
	switch c.view {
	case "replay":
		c.hintText.SetText("回放：#ID 载入 → 改请求后发送")
	case "hex":
		// The HexView owns Undo/Redo internally; the host only needs to make
		// the shortcuts discoverable.
		c.hintText.SetText("Hex：Cmd+Z 撤销 · Ctrl+Y 重做")
	case "rules":
		c.hintText.SetText("规则：点选行后启用 / 停用")
	case "paused":
		c.hintText.SetText("暂停：编辑文本 → 放行 / 丢弃")
	case "ws":
		c.hintText.SetText("WS：选会话 → 输入内容 → 发送")
	default:
		// At 2x DPI only half of the logical hint width is usable by the
		// text shaper; a longer key list was clipped mid-word in real frames.
		c.hintText.SetText("status:4 · tag:重点")
	}
}

// syncServeError mirrors the proxy's last unexpected Serve() failure into GUI
// state. It is called from Layout() every frame because a dead listener emits
// no store notification; without it the status line would keep claiming
// 监听中. Returns true when the state changed and needs a repaint.
func (c *Controller) syncServeError() bool {
	read := c.serveErrorFn
	if read == nil {
		read = c.proxy.ServeError
	}
	text := ""
	if err := read(); err != nil {
		text = err.Error()
	}
	if text == c.serveErrText {
		return false
	}
	c.serveErrText = text
	return true
}

// kernelStateSignature is the exact set of getters updateKernelState()
// renders. It is deliberately a string comparison rather than a widget
// repaint: SetText/SetContent would mark the tree dirty on every frame.
func (c *Controller) kernelStateSignature() string {
	fp := ""
	if ca := c.proxy.CA(); ca != nil {
		fp = ca.Fingerprint()
	}
	allow, bypass := c.proxy.MITMHosts()
	var presets strings.Builder
	for _, p := range c.proxy.FilterPresets() {
		presets.WriteString(p.Name)
		presets.WriteByte('=')
		presets.WriteString(p.Query)
		presets.WriteByte(';')
	}
	// ProxyStatus covers the listener and the external chain: an upstream set
	// from the CLI/editor, a Serve() failure or a finished probe must refresh
	// the working-status row even though no Store notification fires.
	st := c.proxy.Status()
	// The physical egress, exclusions and rule counts can change out of band
	// (CLI flags, a config set import, an upstream change) while the listener
	// state stays the same; they must still refresh the working-status row.
	tunGuard := fmt.Sprintf("|%s|%d|%d|%s",
		st.TUNEgress, st.TUNInboundRules, st.TUNOutboundRules, strings.Join(st.TUN.Exclude, ","))
	return fmt.Sprintf("%t|%s|%s|%s|%s|%s|%s|%s|%s|%s|%s|%t|%s|%s|%s|%t|%s|%s|%t|%s|%d|%s|%s|%s|%d|%d|%t|%s",
		c.proxy.MITMEnabled(), fp,
		strings.Join(allow, ","), strings.Join(bypass, ","),
		c.proxy.SpoolDir(), c.proxy.Breakpoints.Timeout(), c.store.AutoSavePath(),
		c.proxy.Throttle().String(), strings.Join(c.proxy.Tools(), ","), presets.String(),
		st.Upstream.ShortURL(), st.Upstream.Enabled, st.UpstreamState, st.UpstreamError,
		strings.Join(st.Upstream.Bypass, ","), st.Running, st.ServeError, st.Addr,
		st.PAC, st.StateLabel(), len(st.Upstream.Bypass),
		st.TUNState, st.TUN.Name, st.TUN.Address, st.TUN.MTU,
		st.TUNStats.Connections, st.TUN.Enabled, st.TUNError) + tunGuard
}

// syncProxyState reconciles everything the toolbar label depends on. A proxy
// can also be started/stopped outside the toggle button (tests, CLI wiring),
// so Running() is tracked alongside the serve error, and the kernel getters
// are tracked independently of any store notification.
func (c *Controller) syncProxyState() bool {
	changed := c.syncServeError()
	if running := c.proxy.Running(); running != c.lastRunning {
		c.lastRunning = running
		changed = true
	}
	if key := c.kernelStateSignature(); key != c.lastKernelState {
		c.lastKernelState = key
		c.updateKernelState()
		// The auto-save toggle lives in a dynamically built context menu.
		// Rebuild it so an out-of-band Store change cannot leave the wrong
		// label until the user happens to open the menu again.
		if c.ex != nil {
			c.buildContextMenu()
			// A preset imported out of band must refresh the cycle button's
			// label even though no Store notification fired.
			if c.view == "stats" {
				c.refreshExtras()
			}
		}
		changed = true
	}
	return changed
}

func (c *Controller) updateState() {
	if c.serveErrText != "" {
		c.toggleBtn.SetContent("重新启动")
		// Fixed short copy: the full error is printed to the log, and a bound
		// address plus an error string would be clipped on a 2x DPI toolbar.
		c.stateText.SetText("▲ 代理已断开 · 点「重新启动」")
		c.stateText.SetColor(redClr)
		return
	}
	if c.proxy.Running() {
		c.toggleBtn.SetContent("暂停抓包")
		// Proxyman puts a green "Listening on <addr>" badge in the middle
		// of the window bar; keep the running word at the front so the
		// important state survives if a narrow window clips the tail.
		c.stateText.SetText("● 运行中 · Listening on " + c.proxy.ListenAddr())
		c.stateText.SetColor(greenClr)
	} else {
		c.toggleBtn.SetContent("开始抓包")
		c.stateText.SetText("○ 已暂停 · " + c.proxy.ListenAddr())
		c.stateText.SetColor(textMuted)
	}
}

// editKey identifies one editable byte buffer. Response edits are kept too:
// they are local to this session and do not alter the captured record.
func editKey(id int, mode string) string {
	return fmt.Sprintf("%d|%s", id, mode)
}

func (c *Controller) rememberEdit(b []byte) {
	if c.selected < 0 || c.selected >= len(c.records) {
		return
	}
	r := &c.records[c.selected]
	c.edited[editKey(r.ID, c.mode)] = append([]byte(nil), b...)
	side := "响应"
	if c.mode == "request" {
		side = "请求"
	}
	c.postMessage(fmt.Sprintf("已编辑 #%d 的%s字节（%d bytes）", r.ID, side, len(b)))
}

func (c *Controller) currentBody(request bool) []byte {
	if c.selected < 0 || c.selected >= len(c.records) {
		return nil
	}
	r := &c.records[c.selected]
	side := "response"
	if request {
		side = "request"
	}
	if b, ok := c.edited[editKey(r.ID, side)]; ok {
		return append([]byte(nil), b...)
	}
	// A spool file only ever holds the response body; when loaded it wins
	// over the capped in-memory preview.
	if !request {
		if b, ok := c.spoolBodies[r.ID]; ok {
			return append([]byte(nil), b...)
		}
	}
	return r.RawBody(request)
}

// loadSpooledBody is the GUI entry point for the kernel's full-body spool.
// Without it the kernel capability is unreachable: the inspector would show
// only the 16K preview and print the file path as plain text.
func (c *Controller) loadSpooledBody(id int) error {
	rec, ok := c.store.Get(id)
	if !ok {
		return fmt.Errorf("找不到会话 #%d", id)
	}
	full, err := c.store.SpooledBody(&rec)
	if err != nil {
		return err
	}
	if _, exists := c.spoolBodies[id]; !exists {
		for len(c.spoolBodies) >= maxCachedSpoolBodies {
			oldest := 0
			for cached := range c.spoolBodies {
				if oldest == 0 || cached < oldest {
					oldest = cached
				}
			}
			delete(c.spoolBodies, oldest)
		}
	}
	c.spoolBodies[id] = full
	// The full body belongs to the response half; silently leaving the
	// request tab selected would show unchanged request bytes and look like
	// the action did nothing.
	c.mode = "response"
	c.loadedKey = ""
	if i := c.indexOfID(id); i >= 0 {
		c.selectRecordIndex(i)
	} else {
		c.updateDetail()
	}
	c.updateTabs()
	c.postMessage(fmt.Sprintf("已载入 #%d 的完整响应体（%d 字节）", id, len(full)))
	return nil
}

func (c *Controller) detailKey() string {
	// Include the view and the snapshot size even without a selection:
	// aggregate views (stats/hosts) must refresh when traffic changes.
	// The two header lines are clipped to a measured pixel budget, so the
	// available width must participate in the cache key: refresh() can run
	// before the first Layout (no bounds yet), and a resize changes them.
	base := fmt.Sprintf("%s|%s|%d|%d|%d|%.0f", c.view, c.mode,
		len(c.records), len(c.visible), c.store.Len(), c.metricsText.Bounds().Width)
	// The replay header summarises the editable form, so its key must include
	// the form values — otherwise typing a new URL or body leaves a stale
	// summary until the next capture happens.
	if c.view == "code" {
		return base + "|code|" + string(c.ex.codeLang)
	}
	if c.view == "waterfall" {
		return base + "|wf|" + c.waterfallKey()
	}
	if c.view == "replay" {
		return fmt.Sprintf("%s|replay|%d|%s|%s|%s|%s|%d", base, c.rpFromID,
			c.rpMethod.Value(), c.rpURL.Value(), c.rpHeaders.Value(),
			c.rpBody.Value(), c.selected)
	}
	if c.selected < 0 || c.selected >= len(c.records) {
		return base
	}
	r := &c.records[c.selected]
	// Protocol metadata can change without a new capture (WebSocket frames,
	// rule hits, annotations), so it must participate in the refresh key.
	// A loaded spool body replaces both the text and the hex data without any
	// store notification, so its presence and size must be part of the key.
	fullLen := 0
	if b, ok := c.spoolBodies[r.ID]; ok {
		fullLen = len(b)
	}
	return fmt.Sprintf("%s|%d|%s|%d|%d|%d|%s|%d|%d|%s|%s|%s|%s|%d|%s", base, r.ID,
		r.Status, len(r.ReqRaw), len(r.RespRaw), r.RespSize,
		r.Proto, len(r.RuleHits), len(r.Frames), r.Breakpoint, r.Note,
		r.BodyPath, strings.Join(r.Tags, ","), fullLen, timingKey(r))
}

// timingKey keeps the inspector header and the structured panel honest when
// the phase breakdown arrives with the completed record.
func timingKey(r *capture.Record) string {
	if r.Timing == nil {
		return ""
	}
	return fmt.Sprintf("t%.3f|%.3f|%v", r.Timing.TTFB(), r.Timing.Receive, r.Timing.Reused)
}

func (c *Controller) updateDetail() {
	// Every early return (no selection, replay editor, aggregate views) must
	// leave the structured panel in the right state too.
	defer c.syncDescriptions()
	defer c.syncRequestHeaders()
	key := c.detailKey()
	if key == c.loadedKey {
		return
	}
	c.loadedKey = key
	if c.extraViewsActive() {
		switch c.view {
		case "diff":
			c.metaText.SetText(fmt.Sprintf("会话对比 · A=#%d  B=#%d", c.ex.diffLeft, c.ex.diffRight))
			c.metricsText.SetText("在列表右键选择「设为对比 A / B」，逐行比较请求或响应")
		case "code":
			c.metaText.SetText(fmt.Sprintf("生成代码 · #%d", c.selectedID()))
			c.metricsText.SetText("语言 " + c.ex.codeLang.Label() + " · 点「语言」切换 · 点「复制代码」写入剪贴板")
		case "waterfall":
			c.metaText.SetText("时序瀑布 · DNS / TCP / TLS / 发送 / 等待 / 接收")
			c.metricsText.SetText("按当前筛选的会话排序 · 点击任意行选中该会话")
		case "stats":
			c.metaText.SetText("流量统计 · 按状态码分布")
			c.metricsText.SetText("状态码柱状图 + 错误 / 回放 / 流量汇总")
		case "hosts":
			c.metaText.SetText("按主机分组")
			c.metricsText.SetText("点击主机行可筛选列表；点击会话行可打开详情")
		case "rules":
			c.metaText.SetText("规则引擎 · 按顺序作用于每个请求")
			c.metricsText.SetText("Block / Rewrite / Map Local / Map Remote")
		case "paused":
			c.metaText.SetText("在线断点 · 暂停的请求")
			c.metricsText.SetText("放行前可改方法 / URL / 请求头 / 请求体")
		case "ws":
			c.metaText.SetText("WebSocket 帧注入 · 声明式规则")
			c.metricsText.SetText("发送框作用于选中会话 · 规则随配置集导出")
		}
		c.metaText.SetColor(textMain)
		c.refreshExtras()
		c.updateStatus()
		return
	}
	if c.view == "replay" {
		source := "自定义请求"
		if c.rpFromID > 0 {
			source = fmt.Sprintf("载入自 #%d", c.rpFromID)
		}
		c.metaText.SetText("回放编辑器 · " + shorten(strings.TrimSpace(c.rpURL.Value()), 40))
		c.metaText.SetColor(textMain)
		c.metricsText.SetText(fmt.Sprintf("%s  ·  %s  ·  请求体 %d bytes",
			source, strings.TrimSpace(c.rpMethod.Value()), len([]byte(c.rpBody.Value()))))
		c.updateStatus()
		return
	}
	if c.selected < 0 || c.selected >= len(c.records) {
		c.metaText.SetText("未选中会话 · 点击左侧列表查看请求与响应")
		c.metaText.SetColor(textMuted)
		c.metricsText.SetText("")
		c.configureJSONHighlight("", "")
		c.textView.SetText("")
		c.hexView.SetData(nil)
		c.updateStatus()
		return
	}
	r := &c.records[c.selected]
	target := r.PathLabel()
	if r.Tunnel {
		target = ""
	}
	c.metaText.SetText(c.fitText(fmt.Sprintf("#%d  %s %s",
		r.ID, r.Method, target), c.metaText.Bounds().Width, c.metaText.FontSize()))
	c.metaText.SetColor(statusColor(r))
	request := c.mode == "request"
	metrics := []string{r.Host, r.StatusLabel(), r.SizeLabel(), r.DurationLabel()}
	if r.Tunnel {
		// SchemeLabel() returns the 13-character "HTTPS/CONNECT", which the
		// single 12px header row clips at 2x DPI. The status bar already says
		// HTTPS tunnels are not decrypted, so the short method name is enough.
		metrics = append(metrics, "CONNECT")
	}
	// Surface the second-layer decode layer: the Text view shows decompressed
	// and pretty-printed content while Hex/Replay still use the wire bytes.
	// Keep the labels short — this line is clipped at 2x DPI on narrow panes.
	if !request {
		var full []byte
		if b, ok := c.spoolBodies[r.ID]; ok {
			full = b
			metrics = append(metrics, fmt.Sprintf("完整体 %d B", len(full)))
		}
		label := r.BodyEncodingLabel(false)
		if full != nil {
			label = r.BodyEncodingLabelWith(full, false)
		}
		if label != "" {
			metrics = append(metrics, shorten(label, 10))
		}
		displayText := ""
		if full != nil {
			displayText, _ = capture.DecodeBody(full, r.RespHeaders)
		} else {
			displayText, _ = r.DisplayBody(false)
		}
		if capture.IsJSONBody(displayText, "") {
			metrics = append(metrics, "JSON")
		}
	}
	// The header row is one narrow line. Fit whole fields to the measured
	// width instead of letting the renderer cut the tail off mid-field (the
	// duration was lost on long host:port values).
	c.metricsText.SetText(c.fitFields(metrics, "  ·  ",
		c.metricsText.Bounds().Width, 12))

	var bodyText string
	if request {
		bodyText = r.RequestText()
	} else if full, ok := c.spoolBodies[r.ID]; ok {
		bodyText = r.ResponseTextWithBody(full)
	} else {
		bodyText = r.ResponseText()
	}
	diagnostics := kernelDiagnostics(r, request)
	c.configureJSONHighlight(bodyText, diagnostics)
	// Protocol-level diagnostics are appended after the wire text; the
	// highlighter bounds now cover only the real JSON body.
	c.textView.SetText(bodyText + diagnostics)

	c.hexView.SetData(c.currentBody(request))
	c.updateStatus()
}

// FrameWarnings returns a copy of the non-fatal HTML parse findings from the
// declarative frame, so a host can feed them into its own diagnostics.
func (c *Controller) FrameWarnings() []ui.ParseWarning {
	return append([]ui.ParseWarning(nil), c.htmlWarnings...)
}

func (c *Controller) updateStatus() {
	sel := "无"
	if c.selected >= 0 && c.selected < len(c.records) {
		sel = fmt.Sprintf("#%d", c.records[c.selected].ID)
	}
	var total int
	for i := range c.records {
		total += c.records[i].RespSize
	}
	// Keep this short: the status line is one physical row. At 2x DPI the
	// old double-spaced separators and verbose labels needed ~796px while
	// only ~624px were usable, so the tail (and the message) were clipped.
	mode := "隧道透传"
	if c.proxy.MITMEnabled() {
		mode = "已解密"
	}
	extra := ""
	if n := len(c.proxy.Rules.List()); n > 0 {
		extra += fmt.Sprintf(" · 规则 %d", n)
	}
	if n := c.proxy.Breakpoints.PendingCount(); n > 0 {
		extra += fmt.Sprintf(" · 暂停 %d", n)
	}
	if c.ex != nil {
		if n := len(c.table.SelectedRows()); n > 1 {
			extra += fmt.Sprintf(" · 多选 %d", n)
		}
		if len(c.ex.hostFilters) > 0 {
			extra += " · " + c.hostFilterLabel()
		}
	}
	if c.currentFilter().IsStructured() {
		extra += " · 结构化筛选"
	}
	if c.rangeFilterActive() {
		extra += " · 范围"
	}
	if c.autoSaveEnabled() {
		extra += " · 自动保存"
	}
	// The external chain is part of the proxy's working state too; show its
	// kind on the always-visible status line, details live in the stats view.
	if up := c.proxy.Upstream(); up.Enabled {
		extra += " · 上游 " + up.Kind()
	}
	// Unknown tags in frameHTML degrade to empty boxes. Keep the finding on
	// the status line for as long as it exists instead of a one-shot toast.
	if n := len(c.htmlWarnings); n > 0 {
		extra += fmt.Sprintf(" · HTML 告警 %d：<%s>", n, shorten(c.htmlWarnings[0].Tag, 12))
	}
	// An empty message used to leave a dangling separator at the end of the
	// status line; only append it when there is something to report.
	tail := ""
	if strings.TrimSpace(c.message) != "" {
		// The toast carries the full text; the status line only needs a short
		// reminder that something happened.
		tail = " · " + shorten(c.message, 16)
	}
	label := runLabel(c.proxy.Running())
	if c.serveErrText != "" {
		label = "已断开"
	}
	// avg lives in the stats view's metrics row; dropping it here is what
	// lets the always-visible working-state segments fit the physical row.
	c.statusText.SetText(fmt.Sprintf(
		"会话 %d · 显示 %d · 选中 %s%s · 流量 %s · %s %s · %s%s",
		len(c.records), len(c.visible), sel, extra, humanBytes(total),
		c.proxy.ListenAddr(), label, mode, tail))
}

func humanBytes(n int) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	if n < 1024*1024 {
		return fmt.Sprintf("%.1f KB", float64(n)/1024)
	}
	return fmt.Sprintf("%.1f MB", float64(n)/(1024*1024))
}

func runLabel(running bool) string {
	if running {
		return "监听中"
	}
	return "已暂停"
}

func statusColor(r *capture.Record) uimath.Color {
	if r.Err != "" || strings.HasPrefix(r.Status, "4") || strings.HasPrefix(r.Status, "5") {
		return redClr
	}
	return textMain
}

// shorten clips on rune boundaries so a UTF-8 path never breaks mid-character.
func shorten(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}

// fitFields joins fields in priority order, dropping whole trailing fields
// until the line fits. The library owns this now (widget.FitFields), so the
// host and every widget budget captions with the same tracked-width measure.
func (c *Controller) fitFields(parts []string, sep string, maxW, size float32) string {
	return widget.FitFields(c.cfg, parts, sep, maxW, size)
}

// textWidth is the width the real frame draws: font advances plus the
// size-specific tracking emitText applies per glyph. widget.MeasuredWidth is
// that measure; the old host-side copy used to drift from the library policy.
func (c *Controller) textWidth(s string, size float32) float32 {
	return widget.MeasuredWidth(c.cfg, s, size)
}

// clipLabel fits a Text's current caption to its own bounds. It only calls
// SetText when the fitted copy differs, so Layout cannot dirty the tree on
// every frame and the caption's owner keeps its own source of truth.
func (c *Controller) clipLabel(w *widget.Text, size float32) {
	if w == nil {
		return
	}
	s := c.fitText(w.Text(), w.Bounds().Width, size)
	if s != w.Text() {
		w.SetText(s)
	}
}

// clipHint fits the toolbar's shortcut caption to the gap left between the
// quick filters and the range sliders. Whole " · " segments go first; a
// dangling separator and a half-word ellipsis were both visible in frames.
func (c *Controller) clipHint() {
	w := c.hintText
	if w == nil {
		return
	}
	s := c.fitFields(strings.Split(w.Text(), " · "), " · ", w.Bounds().Width, w.FontSize())
	if s != w.Text() {
		w.SetText(s)
	}
}

// fitTabsHints drops whole tab names from the two pane hint rows instead of
// letting the renderer cut a name in half. The hints are decorative (the
// pane tab itself is the actionable control), so a short list reads better
// than an ellipsis appended to "Summ…".
func (c *Controller) fitTabsHints() {
	fit := func(w *widget.Text, parts []string) {
		if w == nil {
			return
		}
		s := c.fitFields(parts, "   ", w.Bounds().Width, w.FontSize())
		if s != w.Text() {
			w.SetText(s)
		}
	}
	fit(c.reqTabsText, []string{"Header", "Query", "Body", "Raw", "Summary", "+"})
	fit(c.respTabsText, []string{"Header", "Body", "Raw", "Treeview", "+"})
}

// fitText clips to a measured pixel budget, appending one ellipsis at the
// exact boundary. Delegated to widget.FitText (v0.4.0+).
func (c *Controller) fitText(s string, maxW, size float32) string {
	return widget.FitText(c.cfg, s, maxW, size)
}
