package panel

import (
	"fmt"
	"math"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// extras holds the "first layer" widgets: controls that already existed in
// the UI library and only needed a host to wire them up. Keeping them in one
// struct leaves the original window.go layout logic readable.
type extras struct {
	viewTabs  *widget.Tabs
	ctxMenu   *widget.ContextMenu
	toast     *widget.Notification
	splitter  *widget.Splitter
	diff      *widget.DiffView
	plot      *widget.Plot
	statsText *widget.Text
	// Report actions live in the free lower half of the stats view. Adding
	// them to the context menu instead would push the already-clamped popup
	// past the status bar.
	reportCSVBtn      *widget.Button
	reportMDBtn       *widget.Button
	importHARBtn      *widget.Button
	deleteFilteredBtn *widget.Button
	// The remaining kernel surfaces live in the stats view's free lower half:
	// replace-import, runtime MITM, MITM host scope and annotations.
	restoreJSONBtn *widget.Button
	restoreHARBtn  *widget.Button
	mitmBtn        *widget.Button
	mitmHostsBtn   *widget.Button
	annotateBtn    *widget.Button
	flushSaveBtn   *widget.Button
	caPEMBtn       *widget.Button
	// Network-condition simulation: cycles the named presets in the stats
	// view's free lower half, next to the other kernel state actions.
	throttleBtn *widget.Button
	// One-click access to the new structured tag filter.
	tagFilterBtn *widget.Button
	// Session pins: toggle the selected row and filter down to pins.
	pinBtn          *widget.Button
	pinnedFilterBtn *widget.Button
	filterPresetBtn *widget.Button
	// External proxy chain: a JSON settings editor plus a working-status row.
	upstreamBtn    *widget.Button
	proxyStateText *widget.Text
	// Global capture: a JSON settings editor. Opening the device stays an
	// explicit privileged action (-tun), just like editing the routing table.
	tunBtn *widget.Button
	// One-click network tools share the JSON kernel editor.
	toolsBtn *widget.Button
	// The code view hosts the API-document export and the scripting editor:
	// both belong next to "Copy as ..." rather than in the already-full
	// stats action grid.
	postmanBtn   *widget.Button
	scriptingBtn *widget.Button
	// Configuration presets: one JSON editor for the whole ProxyConfig, plus
	// file actions that make a preset portable across machines.
	configBtn       *widget.Button
	configExportBtn *widget.Button
	configImportBtn *widget.Button
	// Inspector find bar: the ui library already has text and byte search;
	// Proxyware only needed to surface it for the Text and Hex views.
	findInput  *widget.Input
	findNext   *widget.Button
	findPrev   *widget.Button
	findClear  *widget.Button
	findInfo   *widget.Text
	findActive bool // last search was on the text view, not the hex view
	// Sequence / waterfall view: one read-only PlainTextView whose coloured
	// runs are the real httptrace phase breakdown of each visible session.
	waterfall       *widget.PlainTextView
	waterfallInfo   *widget.Text
	waterfallIDs    []int
	waterfallSpans  map[int][]widget.PlainTextSpan
	waterfallHeader string
	// Code view: one read-oriented editor plus a language switch.
	codeEditor       *widget.TextArea
	codeInfo         *widget.Text
	codeLangBtn      *widget.Button
	copyCodeBtn      *widget.Button
	codeLang         capture.SnippetKind
	kernelStateText  *widget.Text
	kernelStateText2 *widget.Text
	kernelEditor     *widget.TextArea
	kernelEditorInfo *widget.Text
	kernelSave       *widget.Button
	kernelCancel     *widget.Button
	hostTree         *widget.Tree
	hostInfo         *widget.Text
	// RangeInput draws only its track and thumbs; these labels show the
	// current numeric window next to each slider.
	durationLabel *widget.Text
	sizeLabel     *widget.Text

	// Rule and breakpoint views own the same detail rectangle as diff/stats/
	// hosts, so no new CSS geometry is needed for the kernel features.
	rulesTable      *widget.Table
	rulesInfo       *widget.Text
	ruleToggle      *widget.Button
	ruleDelete      *widget.Button
	ruleEdit        *widget.Button
	ruleNew         *widget.Button
	ruleEditor      *widget.TextArea
	ruleEditorInfo  *widget.Text
	ruleSave        *widget.Button
	ruleCancel      *widget.Button
	breakRulesBtn   *widget.Button
	ruleIDs         []string
	ruleSelected    string
	pausedTable     *widget.Table
	pausedInfo      *widget.Text
	pausedEditor    *widget.TextArea
	pausedContinue  *widget.Button
	pausedDrop      *widget.Button
	pausedIDs       []string
	pausedSelected  string
	pausedEditorKey string
	// pausedEditorOriginal is the untouched rendering; an unchanged editor
	// must never replace a streaming body with a truncated preview.
	pausedEditorOriginal string

	// WS frame injection: one live-session send box plus the declarative
	// rules that also round-trip through config sets.
	wsRulesTable *widget.Table
	wsInfo       *widget.Text
	wsPayload    *widget.Input
	wsDirection  *widget.Button
	wsSend       *widget.Button
	wsRuleSave   *widget.Button
	wsRuleDelete *widget.Button
	wsRuleIDs    []string
	wsRulePick   int
	wsDir        string // "client" | "server"

	all []widget.Widget

	sortKey    string
	sortDesc   bool
	splitRatio float32
	diffLeft   int
	diffRight  int
	// hostFilters is the set of hosts selected in the hosts tree. The tree's
	// own selection is the single source of truth; no parallel string state.
	hostFilters map[string]bool
	menuRecord  int
	toastX      float32
	toastY      float32
}

type appendable interface{ AppendChild(widget.Widget) }

func (c *Controller) initExtras(parent appendable) {
	cfg, tree := c.cfg, c.tree
	// Proxyman's default list is ascending by # (oldest at the top, new
	// traffic appended) with the ^ caret in the # header. The controller's
	// numeric sort is the single source of that order.
	e := &extras{splitRatio: 0.48, sortKey: "id", sortDesc: false}

	// Eleven tabs must fit the detail column. Tabs owns its header padding
	// now, so no cloned Config is needed: 5.5pt keeps the headers inside the
	// ~484pt detail width (see the real-frame tab budget guards). The WS tab
	// uses a two-glyph Latin label so it costs less than a Chinese caption.
	e.viewTabs = widget.NewTabs(tree, []widget.TabPanel{
		{Value: "text", Label: "Text"},
		{Value: "hex", Label: "Hex"},
		{Value: "replay", Label: "回放"},
		{Value: "diff", Label: "对比"},
		{Value: "stats", Label: "统计"},
		{Value: "hosts", Label: "主机"},
		{Value: "rules", Label: "规则"},
		{Value: "paused", Label: "暂停"},
		{Value: "code", Label: "代码"},
		{Value: "waterfall", Label: "时序"},
		{Value: "ws", Label: "WS"},
	}, cfg)
	// Font size and tab padding come from applyChromeTypography(), the one
	// place that owns the dense-chrome caption scale.
	e.viewTabs.OnChange(func(v string) { c.setView(v) })

	e.ctxMenu = widget.NewContextMenu(tree, cfg)
	// The Proxyman list has 13 columns, so the visibility section adds 13
	// entries. A 22pt (macOS menu) rhythm keeps the whole menu inside the
	// window instead of dropping entries or painting over the status bar.
	e.ctxMenu.SetItemHeight(22)
	e.ctxMenu.SetWidth(208)

	e.toast = widget.NewNotification(tree, "提示", "", cfg)
	e.toast.Close() // starts visible by default; a toast must wait for Show()
	e.toast.SetDuration(2800)
	e.toast.SetWidth(300)

	e.splitter = widget.NewSplitter(tree, cfg)
	e.splitter.SetDirection(widget.SplitterVertical)
	e.splitter.SetMinRatio(0.35)
	e.splitter.SetMaxRatio(0.78)
	// The library defaults the Home / double-click restore point to 0.5,
	// which does not match this frame's 48% list-to-inspector split. Without
	// this, resetting the divider visibly jumps the whole CSS layout.
	e.splitter.SetResetRatio(e.splitRatio)
	e.splitter.SetRatio(e.splitRatio)
	e.splitter.OnRatioChange(func(r float32) { e.splitRatio = r })
	// A full-body splitter would swallow every table click. Only the 16px
	// strip around the painted horizontal divider is hittable; everything
	// else falls through to the widgets underneath.
	e.splitter.SetHitTestFunc(func(lx, ly float32) bool {
		b := e.splitter.Bounds()
		return math.Abs(float64(ly-b.Height*e.splitter.Ratio())) <= 8
	})

	e.diff = widget.NewDiffView(tree, cfg)
	e.plot = widget.NewPlot(tree, cfg)
	e.statsText = widget.NewText(tree, "", cfg)
	e.statsText.SetFontSize(12)
	e.statsText.SetColor(textMuted)
	e.reportCSVBtn = widget.NewButton(tree, "导出 CSV", cfg)
	e.reportCSVBtn.OnClick(c.RunExportCSV)
	e.reportMDBtn = widget.NewButton(tree, "导出报告", cfg)
	e.reportMDBtn.OnClick(c.RunExportMarkdown)
	e.importHARBtn = widget.NewButton(tree, "导入 HAR", cfg)
	e.importHARBtn.OnClick(c.RunImportHAR)
	e.deleteFilteredBtn = widget.NewButton(tree, "删除筛选", cfg)
	e.deleteFilteredBtn.OnClick(c.deleteFiltered)
	e.restoreJSONBtn = widget.NewButton(tree, "替换 JSON", cfg)
	e.restoreJSONBtn.OnClick(c.RunRestoreJSON)
	e.restoreHARBtn = widget.NewButton(tree, "替换 HAR", cfg)
	e.restoreHARBtn.OnClick(c.RunRestoreHAR)
	e.mitmBtn = widget.NewButton(tree, "开启解密", cfg)
	e.mitmBtn.OnClick(c.toggleMITM)
	e.mitmHostsBtn = widget.NewButton(tree, "解密范围", cfg)
	e.mitmHostsBtn.OnClick(func() { c.openKernelEditor("mitm-hosts") })
	e.annotateBtn = widget.NewButton(tree, "编辑备注", cfg)
	e.annotateBtn.OnClick(func() { c.openKernelEditor("annotate") })
	e.flushSaveBtn = widget.NewButton(tree, "立即保存", cfg)
	e.flushSaveBtn.OnClick(c.RunFlushAutoSave)
	e.caPEMBtn = widget.NewButton(tree, "复制 CA", cfg)
	e.caPEMBtn.OnClick(c.CopyCAPEM)
	e.throttleBtn = widget.NewButton(tree, "节流：关闭", cfg)
	e.throttleBtn.OnClick(c.CycleThrottle)
	e.tagFilterBtn = widget.NewButton(tree, "仅看重点", cfg)
	e.tagFilterBtn.OnClick(func() { c.setQuery("tag:重点") })
	e.pinBtn = widget.NewButton(tree, "置顶", cfg)
	e.pinBtn.OnClick(c.ToggleSelectedPin)
	e.pinnedFilterBtn = widget.NewButton(tree, "仅看置顶", cfg)
	e.pinnedFilterBtn.OnClick(func() { c.setQuery("is:pinned") })
	e.filterPresetBtn = widget.NewButton(tree, "筛选预设", cfg)
	e.filterPresetBtn.OnClick(c.CycleFilterPreset)
	e.upstreamBtn = widget.NewButton(tree, "代理设置", cfg)
	e.upstreamBtn.OnClick(func() { c.openKernelEditor("upstream") })
	e.tunBtn = widget.NewButton(tree, "TUN 设置", cfg)
	e.tunBtn.OnClick(func() { c.openKernelEditor("tun") })
	e.toolsBtn = widget.NewButton(tree, "网络工具", cfg)
	e.toolsBtn.OnClick(func() { c.openKernelEditor("tools") })
	e.postmanBtn = widget.NewButton(tree, "导出 Postman", cfg)
	e.postmanBtn.OnClick(c.RunExportPostman)
	e.scriptingBtn = widget.NewButton(tree, "脚本 / Mock", cfg)
	e.scriptingBtn.OnClick(func() {
		c.setView("stats")
		c.openKernelEditor("scripting")
	})
	e.configBtn = widget.NewButton(tree, "配置集", cfg)
	e.configBtn.OnClick(func() { c.openKernelEditor("config") })
	e.configExportBtn = widget.NewButton(tree, "导出配置", cfg)
	e.configExportBtn.OnClick(c.RunExportConfig)
	e.configImportBtn = widget.NewButton(tree, "加载配置", cfg)
	e.configImportBtn.OnClick(c.RunImportConfig)
	e.kernelStateText = widget.NewText(tree, "", cfg)
	e.kernelStateText.SetFontSize(12)
	e.kernelStateText.SetColor(textMuted)
	e.kernelStateText2 = widget.NewText(tree, "", cfg)
	e.kernelStateText2.SetFontSize(12)
	e.kernelStateText2.SetColor(textMuted)
	e.proxyStateText = widget.NewText(tree, "", cfg)
	e.proxyStateText.SetFontSize(12)
	e.proxyStateText.SetColor(textMuted)
	e.findInput = widget.NewInput(tree, cfg)
	e.findInput.SetPlaceholder("查找")
	e.findInput.OnChange(func(v string) { c.runFind(v) })
	e.findNext = widget.NewButton(tree, "下一个", cfg)
	e.findNext.OnClick(c.FindNext)
	e.findPrev = widget.NewButton(tree, "上一个", cfg)
	e.findPrev.OnClick(c.FindPrev)
	e.findClear = widget.NewButton(tree, "清除", cfg)
	e.findClear.OnClick(c.ClearFind)
	e.findInfo = widget.NewText(tree, "", cfg)
	e.findInfo.SetFontSize(12)
	e.findInfo.SetColor(textMuted)
	c.textView.OnFindMatch(c.setFindStatus)
	c.hexView.OnFindMatch(c.setFindStatus)
	e.waterfallSpans = make(map[int][]widget.PlainTextSpan)
	e.waterfall = widget.NewPlainTextView(tree, cfg)
	e.waterfall.SetShowLineNumbers(false)
	e.waterfall.SetHighlighter(func(line int, _ string) []widget.PlainTextSpan {
		return e.waterfallSpans[line]
	})
	e.waterfall.OnLineClick(func(line int) { c.selectWaterfallLine(line) })
	e.waterfallInfo = widget.NewText(tree, "", cfg)
	e.waterfallInfo.SetFontSize(12)
	e.waterfallInfo.SetColor(textMuted)
	e.codeLang = capture.SnippetCurl
	e.codeInfo = widget.NewText(tree, "", cfg)
	e.codeInfo.SetFontSize(12)
	e.codeInfo.SetColor(textMuted)
	e.codeEditor = widget.NewTextArea(tree, cfg)
	e.codeLangBtn = widget.NewButton(tree, "语言：cURL", cfg)
	e.codeLangBtn.OnClick(c.CycleSnippetLanguage)
	e.copyCodeBtn = widget.NewButton(tree, "复制代码", cfg)
	e.copyCodeBtn.OnClick(c.CopySnippet)
	e.kernelEditorInfo = widget.NewText(tree, "", cfg)
	e.kernelEditorInfo.SetFontSize(12)
	e.kernelEditorInfo.SetColor(textMuted)
	e.kernelEditor = widget.NewTextArea(tree, cfg)
	e.kernelSave = widget.NewButton(tree, "保存", cfg)
	e.kernelSave.OnClick(c.saveKernelEditor)
	e.kernelCancel = widget.NewButton(tree, "取消", cfg)
	e.kernelCancel.OnClick(c.cancelKernelEditor)
	e.hostInfo = widget.NewText(tree, "", cfg)
	e.hostInfo.SetFontSize(12)
	e.hostInfo.SetColor(textMuted)
	e.hostTree = widget.NewTree(tree, cfg)
	e.hostTree.SetItemHeight(28)
	// Ctrl/Shift multi-select makes a union of hosts filterable at once.
	e.hostTree.SetMultiSelect(true)

	e.durationLabel = widget.NewText(tree, "", cfg)
	e.durationLabel.SetFontSize(12)
	e.durationLabel.SetColor(textMuted)
	e.sizeLabel = widget.NewText(tree, "", cfg)
	e.sizeLabel.SetFontSize(12)
	e.sizeLabel.SetColor(textMuted)

	// --- kernel views: rules and paused breakpoints ---
	rulesCfg := *cfg
	rulesCfg.SpaceMD = 6
	e.rulesTable = widget.NewTable(tree, []widget.TableColumn{
		{ColKey: "name", Title: "名称", Width: 110, Ellipsis: true},
		{ColKey: "kind", Title: "类型", Width: 118},
		{ColKey: "state", Title: "状态", Width: 70, Align: widget.TableAlignCenter},
		{ColKey: "match", Title: "匹配", Width: 0, Ellipsis: true},
	}, &rulesCfg)
	e.rulesTable.SetRowHeight(28)
	e.rulesTable.SetStripe(true)
	e.rulesTable.SetHover(true)
	e.rulesTable.OnRowClick(func(ctx widget.RowEventContext) {
		if ctx.RowIndex >= 0 && ctx.RowIndex < len(e.ruleIDs) {
			e.ruleSelected = e.ruleIDs[ctx.RowIndex]
		}
	})
	e.rulesInfo = widget.NewText(tree, "", cfg)
	e.rulesInfo.SetFontSize(12)
	e.rulesInfo.SetColor(textMuted)
	e.ruleToggle = widget.NewButton(tree, "启用 / 停用", cfg)
	e.ruleToggle.OnClick(func() {
		if e.ruleSelected == "" {
			c.postMessage("请先点选一条规则")
			return
		}
		on := false
		for _, r := range c.proxy.Rules.List() {
			if r.ID == e.ruleSelected {
				on = !r.Enabled
			}
		}
		if ok, err := c.proxy.Rules.SetEnabled(e.ruleSelected, on); err != nil || !ok {
			c.postMessage("切换规则失败")
			return
		}
		c.postMessage("规则状态已更新")
		c.refreshExtras()
	})
	e.ruleDelete = widget.NewButton(tree, "删除规则", cfg)
	e.ruleDelete.OnClick(func() {
		if e.ruleSelected == "" {
			c.postMessage("请先点选一条规则")
			return
		}
		if ok, err := c.proxy.Rules.Remove(e.ruleSelected); err != nil || !ok {
			c.postMessage("删除规则失败")
			return
		}
		e.ruleSelected = ""
		c.postMessage("规则已删除")
		c.refreshExtras()
		c.updateStatus()
		c.tree.MarkDirty(c.tree.Root())
	})
	e.ruleEdit = widget.NewButton(tree, "编辑规则", cfg)
	e.ruleEdit.OnClick(func() {
		if e.ruleSelected == "" {
			c.postMessage("请先点选一条规则")
			return
		}
		c.openRuleEditor(e.ruleSelected)
	})
	e.ruleNew = widget.NewButton(tree, "新建规则", cfg)
	e.ruleNew.OnClick(func() { c.openRuleEditor("") })
	e.ruleEditorInfo = widget.NewText(tree, "", cfg)
	e.ruleEditorInfo.SetFontSize(12)
	e.ruleEditorInfo.SetColor(textMuted)
	e.ruleEditor = widget.NewTextArea(tree, cfg)
	e.ruleEditor.SetPlaceholder(ruleEditorTemplate)
	e.ruleSave = widget.NewButton(tree, "保存", cfg)
	e.ruleSave.OnClick(func() { c.saveRuleEditor() })
	e.ruleCancel = widget.NewButton(tree, "取消", cfg)
	e.ruleCancel.OnClick(func() { c.cancelEditor() })
	e.breakRulesBtn = widget.NewButton(tree, "断点规则", cfg)
	e.breakRulesBtn.OnClick(func() { c.openBreakEditor() })

	e.pausedTable = widget.NewTable(tree, []widget.TableColumn{
		{ColKey: "id", Title: "#", Width: 60},
		{ColKey: "phase", Title: "阶段", Width: 80},
		{ColKey: "method", Title: "方法", Width: 80},
		{ColKey: "url", Title: "URL", Width: 0, Ellipsis: true},
		{ColKey: "rule", Title: "断点", Width: 110, Ellipsis: true},
	}, &rulesCfg)
	e.pausedTable.SetRowHeight(28)
	e.pausedTable.SetStripe(true)
	e.pausedTable.SetHover(true)
	e.pausedTable.OnRowClick(func(ctx widget.RowEventContext) {
		if ctx.RowIndex < 0 || ctx.RowIndex >= len(e.pausedIDs) {
			return
		}
		e.pausedSelected = e.pausedIDs[ctx.RowIndex]
		for _, p := range c.proxy.Breakpoints.PendingList() {
			if p.ID == e.pausedSelected {
				e.loadPendingEditor(p)
			}
		}
	})
	e.pausedInfo = widget.NewText(tree, "", cfg)
	e.pausedInfo.SetFontSize(12)
	e.pausedInfo.SetColor(textMuted)
	e.pausedEditor = widget.NewTextArea(tree, cfg)
	e.pausedContinue = widget.NewButton(tree, "放行", cfg)
	e.pausedContinue.OnClick(func() { c.resolveSelectedPending(capture.BreakContinue) })
	e.pausedDrop = widget.NewButton(tree, "丢弃", cfg)
	e.pausedDrop.OnClick(func() { c.resolveSelectedPending(capture.BreakDrop) })

	// --- WS frame injection ---
	e.wsDir = "client"
	e.wsRulePick = -1
	e.wsRulesTable = widget.NewTable(tree, []widget.TableColumn{
		{ColKey: "name", Title: "名称", Width: 100, Ellipsis: true},
		{ColKey: "host", Title: "主机", Width: 118, Ellipsis: true},
		{ColKey: "dir", Title: "方向", Width: 66},
		{ColKey: "payload", Title: "内容", Width: 0, Ellipsis: true},
	}, &rulesCfg)
	e.wsRulesTable.SetRowHeight(28)
	e.wsRulesTable.SetStripe(true)
	e.wsRulesTable.SetHover(true)
	e.wsRulesTable.OnRowClick(func(ctx widget.RowEventContext) {
		if ctx.RowIndex < 0 || ctx.RowIndex >= len(e.wsRuleIDs) {
			return
		}
		e.wsRulePick = ctx.RowIndex
	})
	e.wsInfo = widget.NewText(tree, "", cfg)
	e.wsInfo.SetFontSize(12)
	e.wsInfo.SetColor(textMuted)
	e.wsPayload = widget.NewInput(tree, cfg)
	e.wsPayload.SetPlaceholder("要注入的帧内容")
	e.wsDirection = widget.NewButton(tree, "方向：客户端", cfg)
	e.wsDirection.OnClick(func() { c.toggleWSDirection() })
	e.wsSend = widget.NewButton(tree, "发送到会话", cfg)
	e.wsSend.OnClick(func() { c.sendWSFrameFromGUI() })
	e.wsRuleSave = widget.NewButton(tree, "存为规则", cfg)
	e.wsRuleSave.OnClick(func() { c.saveWSFrameRuleFromGUI() })
	e.wsRuleDelete = widget.NewButton(tree, "删除规则", cfg)
	e.wsRuleDelete.OnClick(func() { c.deleteWSFrameRuleFromGUI() })

	e.all = []widget.Widget{
		e.viewTabs, e.diff, e.plot, e.statsText, e.hostTree, e.hostInfo,
		e.reportCSVBtn, e.reportMDBtn, e.importHARBtn, e.deleteFilteredBtn,
		e.restoreJSONBtn, e.restoreHARBtn, e.mitmBtn, e.mitmHostsBtn,
		e.annotateBtn, e.flushSaveBtn, e.caPEMBtn, e.throttleBtn, e.tagFilterBtn, e.toolsBtn,
		e.configBtn, e.configExportBtn, e.configImportBtn, e.pinBtn, e.pinnedFilterBtn,
		e.filterPresetBtn, e.upstreamBtn, e.tunBtn, e.proxyStateText,
		e.kernelStateText, e.kernelStateText2, e.kernelEditor,
		e.kernelEditorInfo, e.kernelSave, e.kernelCancel,
		e.codeEditor, e.codeInfo, e.codeLangBtn, e.copyCodeBtn,
		e.postmanBtn, e.scriptingBtn,
		e.waterfall, e.waterfallInfo,
		e.findInput, e.findNext, e.findPrev, e.findClear, e.findInfo,
		e.splitter, e.ctxMenu, e.toast, e.durationLabel, e.sizeLabel,
		e.rulesTable, e.rulesInfo, e.ruleToggle, e.ruleDelete,
		e.ruleEdit, e.ruleNew, e.ruleEditor, e.ruleEditorInfo, e.ruleSave, e.ruleCancel,
		e.breakRulesBtn,
		e.pausedTable, e.pausedInfo, e.pausedEditor, e.pausedContinue, e.pausedDrop,
		e.wsRulesTable, e.wsInfo, e.wsPayload, e.wsDirection,
		e.wsSend, e.wsRuleSave, e.wsRuleDelete,
	}
	for _, w := range e.all {
		absolute(w)
		parent.AppendChild(w)
	}
	c.ex = e
	c.wireRanges()
	c.wireExtras()
}

func (c *Controller) wireExtras() {
	e := c.ex
	// --- header sorting ---
	// Table sorts its own row strings; the controller sorts c.visible with the
	// identical comparator so row index -> record index stays valid.
	c.table.OnSortChange(func(info widget.SortInfo) {
		e.sortKey = info.SortBy
		e.sortDesc = info.Descending
		c.refresh()
	})
	c.table.SetSelectionEnabled(true)
	c.table.OnSelectionChange(func([]int) { c.updateStatus() })

	// --- right-click menu ---
	c.table.OnRowContextMenu(func(ctx widget.RowEventContext) {
		if ctx.RowIndex < 0 || ctx.RowIndex >= len(c.visible) {
			return
		}
		idx := c.visible[ctx.RowIndex]
		e.menuRecord = c.records[idx].ID
		// Rebuild before showing: the auto-save entry is a toggle whose label
		// depends on current state, and ClearItems also resets stale highlight.
		c.buildContextMenu()
		x, y := c.clampMenuPosition(ctx.GlobalX, ctx.GlobalY)
		e.ctxMenu.Show(x, y)
		c.tree.MarkDirty(c.tree.Root())
	})
	c.buildContextMenu()

	// --- host tree ---
	// The selected host nodes ARE the host filter. Clicking a session node
	// only changes the inspector, so restore the tree selection afterwards;
	// otherwise the widget's single new selection would look like "no hosts".
	e.hostTree.OnSelect(func(n *widget.TreeNode) {
		switch {
		case strings.HasPrefix(n.Key, "host:"):
			c.applyHostSelection(strings.TrimPrefix(n.Key, "host:"))
		case strings.HasPrefix(n.Key, "rec:"):
			id, err := strconv.Atoi(strings.TrimPrefix(n.Key, "rec:"))
			if err == nil {
				if i := c.indexOfID(id); i >= 0 {
					c.selectRecordIndex(i)
				}
			}
			c.syncHostSelection()
		}
	})
}

// hostSelectionKeys maps the current host filter back to tree node keys.
func (c *Controller) hostSelectionKeys() []string {
	keys := make([]string, 0, len(c.ex.hostFilters))
	for host := range c.ex.hostFilters {
		keys = append(keys, "host:"+host)
	}
	sort.Strings(keys)
	return keys
}

func (c *Controller) syncHostSelection() {
	c.ex.hostTree.SetSelectedKeys(c.hostSelectionKeys())
}

// hostFilterLabel is the short form used by both the status line and the
// hosts-view caption, so the two surfaces can never disagree.
func (c *Controller) hostFilterLabel() string {
	n := len(c.ex.hostFilters)
	if n == 0 {
		return "全部主机"
	}
	if n == 1 {
		for host := range c.ex.hostFilters {
			return "主机 " + shorten(host, 24)
		}
	}
	return fmt.Sprintf("主机 %d 个", n)
}

// applyHostSelection turns the tree's host selection into the visible-row
// filter. Clicking the only already-filtered host again still clears it,
// preserving the original single-click toggle.
func (c *Controller) applyHostSelection(clicked string) {
	e := c.ex
	next := make(map[string]bool)
	for _, key := range e.hostTree.SelectedKeys() {
		if strings.HasPrefix(key, "host:") {
			next[strings.TrimPrefix(key, "host:")] = true
		}
	}
	if len(next) == 1 && next[clicked] && len(e.hostFilters) == 1 && e.hostFilters[clicked] {
		e.hostFilters = nil
		e.hostTree.ClearSelection()
	} else {
		e.hostFilters = next
	}
	c.refresh()
}

// buildContextMenu recreates the row menu from scratch. It runs on every open
// and whenever auto-save toggles, because the last entry is a stateful label.
// The file actions expose the second-layer capture API (HAR export, JSON
// import, persistence) without adding another toolbar row.
func (c *Controller) buildContextMenu() {
	e := c.ex
	if e == nil {
		return
	}
	m := e.ctxMenu
	m.ClearItems()
	item := func(label string, fn func()) {
		m.AddItem(widget.ContextMenuItem{Label: label, OnClick: fn})
	}
	item("复制 URL", func() { c.copyText(c.menuRecordURL(), "URL") })
	item("复制 cURL", func() { c.copyText(c.menuRecordCurl(), "cURL 命令") })
	item("复制选中行", func() { c.copySelectedRows() })
	item("重放此请求", func() { c.replayRecord(e.menuRecord) })
	item("导出选中会话", func() { c.exportSelected() })
	item("标记为重点", func() {
		if c.store.AddTag(e.menuRecord, "重点") {
			c.postMessage(fmt.Sprintf("已标记 #%d", e.menuRecord))
		}
	})
	// Filter actions live in the stats view's lower action row, not here:
	// the menu is already tall enough that one more item would paint over the
	// status bar (see TestTallContextMenuStopsAboveStatusBar).
	item("删除此会话", func() {
		if n := c.store.Delete(e.menuRecord); n > 0 {
			c.loadedKey = ""
			c.postMessage(fmt.Sprintf("已删除 #%d", e.menuRecord))
		}
	})
	item("屏蔽此路径", func() { c.blockMenuRecordPath() })
	// "查看 Hex" used to live here, but the Hex tab is one click away and the
	// seventh column toggle pushed the menu past the status bar. The same
	// trade-off already moved the filter actions into the stats view.
	// The kernel keeps the complete body of a capped response on disk. This
	// is the only GUI path to it: without this entry the Text/Hex inspectors
	// can never show more than the 16K preview.
	menuRec, menuRecOK := c.store.Get(e.menuRecord)
	m.AddItem(widget.ContextMenuItem{
		Label:    "载入完整响应体",
		Disabled: !menuRecOK || !c.store.HasSpooledBody(&menuRec),
		OnClick: func() {
			if err := c.loadSpooledBody(e.menuRecord); err != nil {
				c.postMessage(err.Error())
			}
		},
	})
	m.AddDivider()
	item("设为对比 A（左）", func() { e.diffLeft = e.menuRecord; c.setView("diff") })
	item("设为对比 B（右）", func() { e.diffRight = e.menuRecord; c.setView("diff") })
	m.AddDivider()
	item("导出 HAR（全部）", func() { c.RunExportHAR() })
	item("导入会话 JSON", func() { c.RunImportJSON() })
	autoLabel := "开启自动保存"
	if c.autoSaveEnabled() {
		autoLabel = "关闭自动保存"
	}
	item(autoLabel, func() { c.ToggleAutoSave() })
	item("复制代理 / CA 信息", c.CopyProxySetup)

	// Column visibility is a runtime view preference. The Table owns the
	// state, so the menu reads it back instead of keeping a second copy, and
	// the last visible column cannot be hidden (that would empty the list).
	m.AddDivider()
	cols := c.table.Columns()
	visibleCount := len(c.table.VisibleColumns())
	for i, col := range cols {
		idx := i
		title := col.Title
		on := c.table.IsColumnVisible(idx)
		label := "隐藏 " + title
		if !on {
			label = "显示 " + title
		}
		m.AddItem(widget.ContextMenuItem{
			Label:    label,
			Disabled: on && visibleCount <= 1,
			OnClick: func() {
				currentlyVisible := c.table.IsColumnVisible(idx)
				c.table.SetColumnVisible(idx, !currentlyVisible)
				verb := "隐藏"
				if !currentlyVisible {
					verb = "显示"
					// A tail column can be off-screen on a narrow window.
					// Pan the list to it instead of reporting a column the
					// operator cannot see.
					c.table.EnsureColumnVisible(idx)
				}
				c.postMessage(fmt.Sprintf("已%s「%s」列", verb, title))
			},
		})
	}
}

// clampMenuPosition keeps a tall menu inside the window. The menu paints at
// its own x/y (not at its layout bounds), so the host must do this itself.
func (c *Controller) clampMenuPosition(x, y float32) (float32, float32) {
	rect := c.ex.ctxMenu.MenuRect()
	node := c.tree.Get(c.root.ElementID())
	if node == nil {
		return x, y
	}
	root := node.Layout().Bounds
	if root.Width <= 0 || root.Height <= 0 {
		return x, y
	}
	const margin float32 = 8
	// The status bar is part of the root, so a long menu must stop above it
	// instead of painting over the counters. The column-visibility group made
	// the menu tall enough to reach the bottom edge.
	const bottomInset = statusH + margin
	if x+rect.Width > root.Width-margin {
		x = root.Width - rect.Width - margin
	}
	if y+rect.Height > root.Height-bottomInset {
		y = root.Height - rect.Height - bottomInset
	}
	if x < margin {
		x = margin
	}
	if y < margin {
		y = margin
	}
	return x, y
}

func (c *Controller) indexOfID(id int) int {
	for i := range c.records {
		if c.records[i].ID == id {
			return i
		}
	}
	return -1
}

func (c *Controller) menuRecord() *capture.Record {
	for i := range c.records {
		if c.records[i].ID == c.ex.menuRecord {
			return &c.records[i]
		}
	}
	return nil
}

func (c *Controller) menuRecordURL() string {
	if r := c.menuRecord(); r != nil {
		return r.AbsoluteURL()
	}
	return ""
}

// blockMenuRecordPath turns the right-clicked session into a persisted Block
// rule. Plain HTTP sessions use their request path; CONNECT tunnels use the
// authority (their Path) plus a Method pin so the rule only fires on tunnels.
func (c *Controller) blockMenuRecordPath() {
	r := c.menuRecord()
	if r == nil || r.Path == "" {
		c.postMessage("该会话无法生成屏蔽规则")
		return
	}
	// A CONNECT session has no request path; its Path holds the authority.
	// RuleMatch.matchesTunnel matches Path against the authority, and the
	// Method pin keeps the rule from ever firing on an ordinary HTTP request.
	match := capture.RuleMatch{Path: r.Path}
	if r.Tunnel {
		match.Method = "CONNECT"
	}
	name := "屏蔽 " + shorten(r.Path, 16)
	if _, err := c.proxy.Rules.Upsert(capture.Rule{
		Name: name, Enabled: true, Kind: capture.RuleBlock,
		Match: match, Status: 403,
		Body: "blocked by Proxyware",
	}); err != nil {
		c.postMessage("添加屏蔽规则失败")
		return
	}
	c.postMessage("已添加：" + name)
	c.refreshExtras()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) menuRecordCurl() string {
	if r := c.menuRecord(); r != nil {
		return r.CurlCommand()
	}
	return ""
}

func (c *Controller) copyText(text, what string) {
	if text == "" {
		c.postMessage("没有可复制的" + what)
		return
	}
	if c.cfg.Platform == nil {
		c.postMessage("当前环境无剪贴板，" + what + "：" + shorten(text, 60))
		return
	}
	c.cfg.Platform.SetClipboardText(text)
	c.postMessage("已复制" + what)
}

// copySelectedRows delegates the TSV formatting to the table itself so the
// visible-column order and hidden-column filtering stay owned by the library.
// CopySelection needs a Platform for the clipboard; report its absence the
// same way copyText does instead of silently doing nothing.
func (c *Controller) copySelectedRows() {
	if c.cfg.Platform == nil {
		c.postMessage("当前环境无剪贴板，无法复制会话行")
		return
	}
	if !c.table.CopySelection() {
		c.postMessage("没有可复制的会话")
		return
	}
	n := len(c.table.SelectedRows())
	if n == 0 {
		// CopySelection falls back to the keyboard cursor row when the
		// selection is empty.
		n = 1
	}
	c.postMessage(fmt.Sprintf("已复制 %d 行", n))
}

func (c *Controller) replayRecord(id int) {
	i := c.indexOfID(id)
	if i < 0 {
		c.postMessage("会话已不存在")
		return
	}
	rec := c.records[i]
	if rec.Tunnel {
		c.postMessage("未解密的 CONNECT 隧道会话无法回放")
		return
	}
	// Send the captured request bytes, not an empty body. If this record is
	// also the one open in the Hex inspector, its edited bytes win — the same
	// rule the replay editor uses.
	body := rec.RawBody(true)
	if rec.ID == c.selectedID() {
		body = c.currentBody(true)
	}
	c.postMessage(fmt.Sprintf("正在重放 #%d …", id))
	go func() {
		nid, err := c.proxy.ReplayID(id, body)
		if err != nil {
			c.postMessage("重放失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("重放完成，已生成新会话 #%d", nid))
	}()
}

func (c *Controller) exportSelected() {
	rows := c.table.SelectedRows()
	ids := make([]int, 0, len(rows))
	for _, ri := range rows {
		if ri >= 0 && ri < len(c.visible) {
			ids = append(ids, c.records[c.visible[ri]].ID)
		}
	}
	if len(ids) == 0 {
		c.postMessage("请先选中会话（Ctrl/Cmd 或 Shift 可多选）")
		return
	}
	path := c.curlFile
	jsonPath := selectedJSONPath(path)
	go func() {
		n, err := c.store.ExportCurl(path, ids)
		if err != nil {
			c.postMessage("导出失败：" + err.Error())
			return
		}
		// Proxyman's "Export selected sessions" produces a re-importable
		// session document too; a shell script alone cannot be loaded back.
		m, err := c.store.ExportJSONIDs(jsonPath, ids)
		if err != nil {
			c.postMessage("导出会话 JSON 失败：" + err.Error())
			return
		}
		if m != n {
			c.postMessage(fmt.Sprintf("cURL 与 JSON 导出条数不一致：%d / %d", n, m))
			return
		}
		c.postMessage(fmt.Sprintf("已导出 %d 条选中会话到 %s（含 %s）", n, path, jsonPath))
	}()
}

// selectedJSONPath derives the sidecar from the cURL path so the two exports
// stay next to each other and one SetCurlFile call redirects both.
func selectedJSONPath(path string) string {
	base := strings.TrimSuffix(path, filepath.Ext(path))
	if base == "" {
		base = path
	}
	return base + "-sessions.json"
}

// --- sorting --------------------------------------------------------------

// tableKeys is the exact order of listColumns(). The Response column keeps
// the historic "size" key so numeric sorting and its guards survive the
// Proxyman relayout.
var tableKeys = []string{
	"id", "url", "client", "method", "status", "time", "duration",
	"request", "size", "ssl", "edited", "tools", "comment",
}

// sizeColumnIndex is shared by the visibility menu tests and the clipboard
// parity tests; a guard in sort_boundary_test.go keeps it honest if another
// column is inserted.
const sizeColumnIndex = 8

func (c *Controller) cellValue(r *capture.Record, key string) string {
	switch key {
	case "id":
		return fmt.Sprintf("%d", r.ID)
	case "url":
		return listURLLabel(r)
	case "client":
		return listClientLabel(r)
	case "method":
		return r.Method
	case "status":
		return r.CodeLabel()
	case "time":
		return listTimeLabel(r)
	case "duration":
		return r.DurationLabel()
	case "request":
		return listSizeLabel(r.ReqSize)
	case "size":
		return listResponseSizeLabel(r)
	case "ssl":
		if r.MITM || r.Tunnel || strings.EqualFold(r.Scheme, "https") {
			return "SSL"
		}
		return ""
	case "edited":
		return c.listEditedLabel(r)
	case "tools":
		return strings.Join(r.Tools, " ")
	case "comment":
		return r.Note
	}
	return ""
}

// sortValue returns the comparison value behind a column. Table itself sorts
// its row strings lexicographically, which puts "10" before "2" and "100B"
// before "20B". refresh() re-sets the rows from c.visible after every
// OnSortChange, so the controller's numeric order is the one actually painted
// and the row-index → record-index mapping stays valid.
func (c *Controller) sortValue(r *capture.Record, key string) (num float64, text string, numeric bool) {
	switch key {
	case "id":
		return float64(r.ID), "", true
	case "size":
		return float64(r.RespSize), "", true
	case "request":
		return float64(r.ReqSize), "", true
	case "time":
		return float64(r.StartedAt.UnixNano()), "", true
	case "duration":
		return float64(r.Duration), "", true
	case "status":
		if code, err := strconv.Atoi(r.Status); err == nil {
			return float64(code), "", true
		}
		// TUNNEL / ERR sessions have no numeric code; keep them in the
		// textual tail of the ordering rather than pretending to be 0.
		return 0, c.cellValue(r, key), false
	}
	return 0, c.cellValue(r, key), false
}

// sortVisible orders the same visible set that SetRows will render.
func (c *Controller) sortVisible() {
	e := c.ex
	if e == nil || e.sortKey == "" {
		return
	}
	col := -1
	for i, k := range tableKeys {
		if k == e.sortKey {
			col = i
			break
		}
	}
	if col < 0 {
		return
	}
	key := e.sortKey
	desc := e.sortDesc
	sort.SliceStable(c.visible, func(i, j int) bool {
		an, at, aNum := c.sortValue(&c.records[c.visible[i]], key)
		bn, bt, bNum := c.sortValue(&c.records[c.visible[j]], key)
		if aNum && bNum {
			if an == bn {
				return false
			}
			if desc {
				return an > bn
			}
			return an < bn
		}
		if aNum != bNum {
			// Numeric codes always precede the textual ERR / TUNNEL labels
			// in ascending order, and follow them in descending order.
			return aNum != desc
		}
		if desc {
			return at > bt
		}
		return at < bt
	})
}

// --- layout ---------------------------------------------------------------

// leftWidth derives the divider position from the draggable splitter ratio.
// The Splitter's min/max are set to the same bounds, so the painted bar and
// the actual panel edge cannot drift apart.
func (e *extras) leftWidth(w float32) float32 {
	return w * e.splitRatio
}

// viewTabsNeed measures the ten tab headers with the same shaper and padding
// the Tabs widget uses. A rune budget cannot tell "Text" from "回放", so a
// fixed reservation silently clipped the last tabs on narrow windows.
func (c *Controller) viewTabsNeed() float32 {
	if c.ex == nil || c.cfg == nil || c.cfg.TextRenderer == nil {
		return 0
	}
	var need float32
	for _, tab := range c.ex.viewTabs.List() {
		need += c.cfg.TextRenderer.MeasureText(tab.Label, c.ex.viewTabs.FontSize()) + c.ex.viewTabs.TabPadding()*2
	}
	return need
}

// findBarWidth reserves only what the measured tab headers leave over. Below
// the minimum usable input width the tabs take the whole strip; search is
// still reachable through the Text/Hex views' own shortcuts, but drawing a
// 40pt input with a clipped placeholder would be worse than none.
func (c *Controller) findBarWidth(dw float32) float32 {
	if !c.findBarActive() {
		return 0
	}
	avail := dw - c.viewTabsNeed() - 12
	if avail > 500 {
		avail = 500
	}
	if avail < 120 {
		return 0
	}
	return avail
}

// placeFindBar lays the search controls out inside the reserved strip. The
// full five-control bar needs 480pt; on narrower windows the trailing
// controls are dropped (never squeezed) so every visible button keeps its
// exact label bounds and the input keeps at least 96pt.
func (c *Controller) placeFindBar(fx, fy, findW float32) {
	e := c.ex
	const (
		gap       = float32(8)
		fieldH    = float32(24)
		minInputW = float32(96)
	)
	if findW >= 480 {
		c.set(e.findInput, fx, fy+2, 164, fieldH)
		c.set(e.findNext, fx+172, fy+2, 72, fieldH)
		c.set(e.findPrev, fx+252, fy+2, 72, fieldH)
		c.set(e.findInfo, fx+332, fy+5, 76, 20)
		// 清除 needs two CJK glyphs plus the Button's SpaceMD*2 padding;
		// 48pt ellipsised the label in the real Metal frame.
		c.set(e.findClear, fx+416, fy+2, 64, fieldH)
		return
	}
	type slot struct {
		w     widget.Widget
		width float32
		h     float32
		dy    float32
	}
	slots := []slot{
		{e.findNext, 72, fieldH, 2}, {e.findPrev, 72, fieldH, 2},
		{e.findClear, 64, fieldH, 2}, {e.findInfo, 76, 20, 5},
	}
	used, n := float32(0), 0
	for _, s := range slots {
		if findW-(used+gap+s.width) < minInputW {
			break
		}
		used += gap + s.width
		n++
	}
	c.set(e.findInput, fx, fy+2, findW-used, fieldH)
	x := fx + findW - used + gap
	for _, s := range slots[:n] {
		c.set(s.w, x, fy+s.dy, s.width, s.h)
		x += s.width + gap
	}
}

func (c *Controller) placeExtras(w, h, leftW, dx, dw, detailY, detailH float32, m frameMetrics) {
	e := c.ex
	if e == nil {
		return
	}
	c.set(e.splitter, m.formX, m.bodyTop, w-m.formX, m.bodyH)
	// Re-sync after a resize: the ratio is authoritative, not a stale bar x.
	e.splitter.SetRatio(e.splitRatio)

	// The tab strip shares its row with the find bar: the ten view tabs take
	// the left part and the find controls take the right, the way Proxyman
	// puts a filter field at the right of its content-type tab row. A fixed
	// 500pt reservation clipped the tab headers on every window narrower
	// than ~1150pt, so the reservation now follows the measured tab budget.
	findW := c.findBarWidth(dw)
	c.set(e.viewTabs, dx, detailY-paneTabH, dw-findW, paneTabH)

	// Bottom-right gutter. The old top-right position (w-316, toolbarH+10)
	// covered the Response button, the inspector tabs and the info header;
	// the replay form now leaves a 320pt gutter so the toast never sits on
	// an editable control. The toolbar-height position is also clear of the
	// view tab strip, which moved to the top of the main column.
	const toastW, toastH float32 = 300, 80
	x, y := w-toastW-12, m.statusTop-toastH-12
	if x < 12 {
		x = 12
	}
	if y < m.bodyTop+8 {
		y = m.bodyTop + 8
	}
	if e.toastX != x || e.toastY != y {
		e.toast.SetPosition(x, y)
		e.toastX, e.toastY = x, y
	}

	// Views that own the detail rectangle. Everything inactive gets zero
	// bounds so its Draw() returns before emitting a command.
	hide := func(list ...widget.Widget) {
		for _, item := range list {
			c.set(item, 0, 0, 0, 0)
		}
	}
	hide(e.diff, e.plot, e.statsText, e.hostTree, e.hostInfo,
		e.reportCSVBtn, e.reportMDBtn, e.importHARBtn, e.deleteFilteredBtn,
		e.restoreJSONBtn, e.restoreHARBtn, e.mitmBtn, e.mitmHostsBtn,
		e.annotateBtn, e.flushSaveBtn, e.caPEMBtn, e.throttleBtn, e.tagFilterBtn, e.toolsBtn,
		e.configBtn, e.configExportBtn, e.configImportBtn, e.pinBtn, e.pinnedFilterBtn,
		e.filterPresetBtn, e.upstreamBtn, e.tunBtn, e.proxyStateText,
		e.codeEditor, e.codeInfo, e.codeLangBtn, e.copyCodeBtn,
		e.postmanBtn, e.scriptingBtn,
		e.waterfall, e.waterfallInfo,
		e.findInput, e.findNext, e.findPrev, e.findClear, e.findInfo,
		e.kernelStateText, e.kernelStateText2, e.kernelEditor, e.kernelEditorInfo,
		e.kernelSave, e.kernelCancel,
		e.rulesTable, e.rulesInfo, e.ruleToggle, e.ruleDelete,
		e.ruleEdit, e.ruleNew, e.ruleEditor, e.ruleEditorInfo, e.ruleSave, e.ruleCancel,
		e.breakRulesBtn,
		e.pausedTable, e.pausedInfo, e.pausedEditor, e.pausedContinue, e.pausedDrop,
		e.wsRulesTable, e.wsInfo, e.wsPayload, e.wsDirection,
		e.wsSend, e.wsRuleSave, e.wsRuleDelete)
	if c.findBarActive() {
		c.placeFindBar(dx+dw-findW, detailY-paneTabH, findW)
	}
	// Both the rules and the paused view can own the same JSON editor widgets.
	placeEditor := func() {
		c.set(e.ruleEditorInfo, dx, detailY, dw, 22)
		c.set(e.ruleEditor, dx, detailY+28, dw, detailH-72)
		c.set(e.ruleSave, dx, detailY+detailH-38, 96, 30)
		c.set(e.ruleCancel, dx+104, detailY+detailH-38, 96, 30)
	}
	switch c.view {
	case "diff":
		c.set(e.diff, dx, detailY, dw, detailH)
	case "stats":
		// Six 30pt action rows, one kernel-state caption between rows 2/3
		// and the working-status line need 271pt below the first row. The
		// plot absorbs any shortage first: fixed rows used to walk straight
		// off the bottom of a 495pt window. Every row keeps the same exact
		// bounds at the default size; only short windows shrink the plot.
		bottom := detailY + detailH
		const gridTop, minPlotH, rowH = float32(40), float32(48), float32(30)
		step := float32(38)
		need := 6.5*step + 24 // status line at 6.5*step, 24pt tall
		plotH := detailH * 0.40
		if detailY+plotH+gridTop+need > bottom {
			plotH = bottom - detailY - gridTop - need
		}
		if plotH < minPlotH {
			plotH = minPlotH
			step = (bottom - detailY - gridTop - plotH - 24) / 6.5
			if step < rowH+1 {
				step = rowH + 1
			}
		}
		c.set(e.plot, dx, detailY, dw, plotH)
		c.set(e.statsText, dx, detailY+plotH+8, dw, 24)
		reportY := detailY + plotH + gridTop
		// u is the row position in step units; 2.75 hosts the kernel-state
		// caption and 6.5 the final working-status line.
		row := func(u float32) float32 { return reportY + u*step }
		placeRow := func(u float32, btns ...*widget.Button) {
			y := row(u)
			if y+rowH > bottom {
				for _, b := range btns {
					c.set(b, 0, 0, 0, 0)
				}
				return
			}
			for j, b := range btns {
				c.set(b, dx+float32(j)*120, y, 112, rowH)
			}
		}
		placeRow(0, e.reportCSVBtn, e.reportMDBtn, e.importHARBtn, e.deleteFilteredBtn)
		placeRow(1, e.restoreJSONBtn, e.restoreHARBtn, e.mitmBtn, e.mitmHostsBtn)
		placeRow(2, e.annotateBtn)
		c.set(e.kernelStateText, dx+120, row(2), dw-120, 24)
		// The state caption sits in the gap between the annotate row and the
		// next button row. Starting it at 2.75*step overlapped the 30pt
		// annotate button by two pixels on every window size.
		stateH := float32(22)
		if room := 1.5*step - 34; room < stateH {
			stateH = room
		}
		if stateH < 12 {
			stateH = 12
		}
		c.set(e.kernelStateText2, dx, row(2)+32, dw, stateH)
		placeRow(3.5, e.flushSaveBtn, e.caPEMBtn, e.throttleBtn, e.tagFilterBtn)
		placeRow(4.5, e.toolsBtn, e.configBtn, e.configExportBtn, e.configImportBtn)
		placeRow(5.5, e.pinBtn, e.pinnedFilterBtn, e.filterPresetBtn, e.upstreamBtn, e.tunBtn)
		if row(6.5)+24 <= bottom {
			c.set(e.proxyStateText, dx, row(6.5), dw, 24)
		} else {
			hide(e.proxyStateText)
		}
		if c.kernelEditorMode != "" {
			// The compact JSON editor replaces the lower action rows so the
			// same rectangle can host both kernel edit surfaces.
			hide(e.annotateBtn, e.flushSaveBtn, e.caPEMBtn, e.throttleBtn, e.tagFilterBtn, e.toolsBtn,
				e.postmanBtn, e.scriptingBtn,
				e.configBtn, e.configExportBtn, e.configImportBtn, e.pinBtn, e.pinnedFilterBtn,
				e.filterPresetBtn, e.upstreamBtn, e.tunBtn, e.proxyStateText,
				e.kernelStateText, e.kernelStateText2)
			editorY := row(2)
			c.set(e.kernelEditorInfo, dx, editorY, dw, 22)
			c.set(e.kernelEditor, dx, editorY+28, dw, bottom-38-(editorY+28)-38)
			c.set(e.kernelSave, dx, bottom-34, 96, 30)
			c.set(e.kernelCancel, dx+104, bottom-34, 96, 30)
		}
	case "code":
		c.set(e.codeInfo, dx, detailY, dw, 22)
		c.set(e.codeLangBtn, dx, detailY+28, 128, 30)
		c.set(e.copyCodeBtn, dx+136, detailY+28, 96, 30)
		// Two 112pt actions follow the code buttons. On a narrow window the
		// tail button is hidden rather than painted past the pane border.
		if dw >= 472 {
			c.set(e.postmanBtn, dx+240, detailY+28, 112, 30)
			c.set(e.scriptingBtn, dx+360, detailY+28, 112, 30)
		} else if dw >= 360 {
			c.set(e.postmanBtn, dx+240, detailY+28, 112, 30)
		}
		c.set(e.codeEditor, dx, detailY+66, dw, detailH-66)
		c.syncCodeEditorWidth()
	case "waterfall":
		c.set(e.waterfallInfo, dx, detailY, dw, 22)
		c.set(e.waterfall, dx, detailY+28, dw, detailH-28)
	case "hosts":
		c.set(e.hostInfo, dx, detailY, dw, 22)
		c.set(e.hostTree, dx, detailY+28, dw, detailH-28)
	case "rules":
		if c.ruleEditorOpen || c.breakEditorOpen {
			placeEditor()
		} else {
			c.set(e.rulesInfo, dx, detailY, dw, 22)
			c.set(e.rulesTable, dx, detailY+28, dw, detailH-72)
			c.set(e.ruleToggle, dx, detailY+detailH-38, 128, 30)
			c.set(e.ruleDelete, dx+136, detailY+detailH-38, 96, 30)
			c.set(e.ruleEdit, dx+240, detailY+detailH-38, 96, 30)
			c.set(e.ruleNew, dx+344, detailY+detailH-38, 96, 30)
		}
	case "paused":
		if c.breakEditorOpen {
			placeEditor()
			break
		}
		tableH := detailH * 0.38
		if tableH < 90 {
			tableH = 90
		}
		c.set(e.pausedInfo, dx, detailY, dw, 22)
		c.set(e.pausedTable, dx, detailY+28, dw, tableH)
		editorY := detailY + 28 + tableH + 8
		editorH := detailH - (editorY - detailY) - 40
		if editorH < 60 {
			editorH = 60
		}
		c.set(e.pausedEditor, dx, editorY, dw, editorH)
		c.set(e.pausedContinue, dx, detailY+detailH-36, 96, 30)
		c.set(e.pausedDrop, dx+104, detailY+detailH-36, 96, 30)
		c.set(e.breakRulesBtn, dx+208, detailY+detailH-36, 104, 30)
	case "ws":
		tableH := detailH * 0.38
		if tableH < 90 {
			tableH = 90
		}
		c.set(e.wsInfo, dx, detailY, dw, 22)
		c.set(e.wsRulesTable, dx, detailY+28, dw, tableH)
		fieldY := detailY + 28 + tableH + 8
		if maxY := detailY + detailH - 74; fieldY > maxY {
			fieldY = maxY
		}
		c.set(e.wsPayload, dx, fieldY, dw-132, 30)
		c.set(e.wsDirection, dx+dw-124, fieldY, 124, 30)
		c.set(e.wsSend, dx, detailY+detailH-36, 104, 30)
		c.set(e.wsRuleSave, dx+112, detailY+detailH-36, 96, 30)
		c.set(e.wsRuleDelete, dx+216, detailY+detailH-36, 96, 30)
	}
}

// --- data for the new views -----------------------------------------------

func (c *Controller) refreshExtras() {
	e := c.ex
	if e == nil {
		return
	}
	switch c.view {
	case "diff":
		a := c.recordTextByID(e.diffLeft)
		b := c.recordTextByID(e.diffRight)
		if e.diffLeft == 0 {
			a = "在会话列表右键选择「设为对比 A」"
		}
		if e.diffRight == 0 {
			b = "在会话列表右键选择「设为对比 B」"
		}
		e.diff.SetTexts(a, b)
	case "stats":
		st := c.store.Stats()
		bars := []float32{
			float32(st.ByStatus["2xx"]), float32(st.ByStatus["3xx"]),
			float32(st.ByStatus["4xx"]), float32(st.ByStatus["5xx"]),
			float32(st.ByStatus["TUNNEL"]),
		}
		e.plot.SetBars(bars)
		// Spread the summary over the three available lines. One long Text
		// line clipped at ~45 characters at 2x DPI, dropping the traffic and
		// latency figures entirely from the real frame.
		c.metaText.SetText(fmt.Sprintf("流量统计 · 共 %d 条会话", st.Total))
		// Duration.String() would print "29.948333ms"; one decimal is enough
		// for a status line and keeps the row from being clipped.
		avg := fmt.Sprintf("%.1f ms", float64(st.AvgDuration.Microseconds())/1000)
		c.metricsText.SetText(fmt.Sprintf("错误 %d · 回放 %d · 下行 %s · 平均 %s",
			st.Errors, st.Replays, humanBytes(int(st.BytesIn)), avg))
		e.statsText.SetText(fmt.Sprintf(
			"2xx %d · 3xx %d · 4xx %d · 5xx %d · 隧道 %d",
			st.ByStatus["2xx"], st.ByStatus["3xx"], st.ByStatus["4xx"],
			st.ByStatus["5xx"], st.ByStatus["TUNNEL"]))
		if c.selected >= 0 && c.selected < len(c.records) && c.records[c.selected].Pinned {
			e.pinBtn.SetContent("取消置顶")
		} else {
			e.pinBtn.SetContent("置顶")
		}
		presetLabel := "筛选预设"
		for _, preset := range c.proxy.FilterPresets() {
			if preset.Query == strings.TrimSpace(c.query) {
				presetLabel = shorten(preset.Name, 5)
				break
			}
		}
		e.filterPresetBtn.SetContent(presetLabel)
		c.updateKernelState()
	case "code":
		c.refreshCodeView()
	case "waterfall":
		c.refreshWaterfall()
	case "hosts":
		c.rebuildHostTree()
	case "rules", "paused":
		c.refreshKernelViews()
	}
}

func (c *Controller) rebuildHostTree() {
	e := c.ex
	byHost := map[string][]int{}
	var hosts []string
	for i := range c.records {
		r := &c.records[i]
		if _, ok := byHost[r.Host]; !ok {
			hosts = append(hosts, r.Host)
		}
		byHost[r.Host] = append(byHost[r.Host], i)
	}
	sort.Strings(hosts)
	roots := make([]*widget.TreeNode, 0, len(hosts))
	for _, host := range hosts {
		children := make([]*widget.TreeNode, 0, len(byHost[host]))
		for _, i := range byHost[host] {
			r := &c.records[i]
			children = append(children, &widget.TreeNode{
				Key:   fmt.Sprintf("rec:%d", r.ID),
				Label: fmt.Sprintf("#%d  %s %s  %s", r.ID, r.Method, shorten(r.PathLabel(), 22), r.CodeLabel()),
			})
		}
		roots = append(roots, &widget.TreeNode{
			Key:      "host:" + host,
			Label:    fmt.Sprintf("%s  (%d)", host, len(children)),
			Children: children,
			Expanded: true,
		})
	}
	// Evictions can remove a host entirely; a stale filter would keep the
	// list empty with no visible explanation.
	alive := make(map[string]bool, len(hosts))
	for _, host := range hosts {
		alive[host] = true
	}
	for host := range e.hostFilters {
		if !alive[host] {
			delete(e.hostFilters, host)
		}
	}
	e.hostTree.SetRoots(roots)
	c.syncHostSelection()
	// One physical row at 2x DPI: a longer caption is clipped at the right
	// edge of the detail pane. Keep the multi-select hint short.
	e.hostInfo.SetText("筛选：" + c.hostFilterLabel() + " · Ctrl/Shift 多选")
}

func (c *Controller) recordTextByID(id int) string {
	for i := range c.records {
		if c.records[i].ID == id {
			r := &c.records[i]
			if c.mode == "request" {
				return r.RequestText()
			}
			return r.ResponseText()
		}
	}
	return ""
}

// showToast is called on the GUI thread when a message is drained.
func (c *Controller) showToast(msg string) {
	if c.ex == nil || msg == "" {
		return
	}
	c.ex.toast.SetTitle("Proxyware")
	// The 300pt panel fits roughly 18 CJK glyphs on one line; a longer
	// message is clipped mid-sentence instead of reading as a complete hint.
	c.ex.toast.SetContent(shorten(msg, 18))
	if strings.Contains(msg, "失败") || strings.Contains(msg, "无法") {
		c.ex.toast.SetTheme(widget.NotificationThemeError)
	} else {
		c.ex.toast.SetTheme(widget.NotificationThemeSuccess)
	}
	c.ex.toast.Show()
}

// hideInactiveInspectors is kept as a single place for view visibility so
// place() and updateDetail() cannot disagree about which surface is active.
func (c *Controller) extraViewsActive() bool {
	switch c.view {
	case "diff", "stats", "hosts", "rules", "paused", "code", "waterfall", "ws":
		return true
	}
	return false
}
