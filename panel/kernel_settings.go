package panel

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"proxyware/capture"
)

// The stats view owns one compact JSON editor shared by the two kernel
// surfaces that have no dedicated form: the MITM host scope and a session's
// note/tags. JSON keeps both round-trippable without adding new widget types.

type mitmHostsDoc struct {
	Allow  []string `json:"allow"`
	Bypass []string `json:"bypass"`
}

type annotationDoc struct {
	Note string   `json:"note"`
	Tags []string `json:"tags"`
}

type toolsDoc struct {
	NoCaching    bool `json:"no_caching"`
	BlockCookies bool `json:"block_cookies"`
}

// upstreamDoc is the editor's shape, deliberately without omitempty: the
// kernel config uses omitempty for portable exports, but an empty form would
// leave the operator with "{}" and no fields to fill in.
type upstreamDoc struct {
	Enabled bool     `json:"enabled"`
	URL     string   `json:"url"`
	Bypass  []string `json:"bypass"`
}

// tunDoc is the TUN editor's shape: the kernel config omits empty fields for
// portable exports, but the form must always show every field.
type tunDoc struct {
	Enabled   bool                  `json:"enabled"`
	Name      string                `json:"name"`
	Address   string                `json:"address"`
	MTU       int                   `json:"mtu"`
	DNS       []string              `json:"dns"`
	Routes    []string              `json:"routes"`
	Exclude   []string              `json:"exclude"`
	Interface string                `json:"interface"`
	Inbound   []capture.TUNRule     `json:"inbound"`
	Outbound  []capture.TUNRule     `json:"outbound"`
	UDP       *capture.TUNUDPConfig `json:"udp"`
}

// scriptingDoc is the one editor surface for both halves of the JS rule
// engine + mock system. Saving it validates the whole document first, then
// installs both lists, so a typo in one mock cannot leave live scripts
// half-updated.
type scriptingDoc struct {
	Scripts []capture.ScriptRule `json:"scripts"`
	Mocks   []capture.MockRule   `json:"mocks"`
}

// editorRules keeps an empty rule list as [] instead of null, so the JSON
// form shows an array the operator can append to.
func editorRules(in []capture.TUNRule) []capture.TUNRule {
	if in == nil {
		return []capture.TUNRule{}
	}
	return in
}

// editorStrings keeps empty lists editable. A nil slice marshals as `null`,
// which reads as "this field is disabled" in a JSON form and makes the user
// guess whether to type a string or an array.
func editorStrings(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

const (
	mitmHostsHint = `{"allow":["*.example.com"],"bypass":["bank.*"]}`
	annotateHint  = `{"note":"重点排查","tags":["重点","retry"]} · 作用于当前选中会话`
	toolsHint     = `{"no_caching":true,"block_cookies":true} · 作用于后续所有会话`
	upstreamHint  = `{"enabled":true,"url":"http://host:8080","bypass":[]}`
	tunHint       = `{"enabled":true,"exclude":["192.0.2.1"],"inbound":[{"action":"direct","ports":["443"]}]}`
	// The info caption has a ~242pt budget at 2x DPI; a field list here was
	// clipped in the real frame, so keep it to the action's meaning.
	configHint    = `配置集 JSON · 保存后整体生效`
	scriptingHint = `{"scripts":[{"name":"demo","enabled":true,"source":"function onRequest(ctx){ctx.log(ctx.path);}"}],"mocks":[]}`
)

func (c *Controller) openKernelEditor(mode string) {
	e := c.ex
	if e == nil {
		return
	}
	var doc any
	switch mode {
	case "mitm-hosts":
		allow, bypass := c.proxy.MITMHosts()
		doc = mitmHostsDoc{Allow: editorStrings(allow), Bypass: editorStrings(bypass)}
		// ~242px usable at 2x DPI; the old caption needed 279px and was
		// clipped mid-word in the real frame.
		e.kernelEditorInfo.SetText("解密范围 · 支持通配符")
	case "tools":
		doc = toolsDoc{NoCaching: c.proxy.NoCaching(), BlockCookies: c.proxy.BlockCookies()}
		e.kernelEditorInfo.SetText("网络工具 JSON · 无缓存 / 屏蔽 Cookie")
	case "config":
		doc = c.proxy.Config()
		e.kernelEditorInfo.SetText(configHint)
	case "upstream":
		up := c.proxy.Upstream()
		doc = upstreamDoc{Enabled: up.Enabled, URL: up.URL, Bypass: editorStrings(up.Bypass)}
		e.kernelEditorInfo.SetText("上游代理 · 支持 http/socks5")
	case "tun":
		t := c.proxy.TUN()
		if !t.Enabled {
			t = capture.DefaultTUNConfig()
		}
		doc = tunDoc{Enabled: t.Enabled, Name: t.Name, Address: t.Address,
			MTU: t.MTU, DNS: editorStrings(t.DNS), Routes: editorStrings(t.Routes),
			Exclude: editorStrings(t.Exclude), Interface: t.Interface,
			Inbound: editorRules(t.Inbound), Outbound: editorRules(t.Outbound), UDP: t.UDP}
		e.kernelEditorInfo.SetText("TUN 全局捕获 · 仅保存配置")
	case "scripting":
		doc = scriptingDoc{Scripts: editorScripts(c.proxy.Scripts.List()), Mocks: editorMocks(c.proxy.Mocks.List())}
		e.kernelEditorInfo.SetText("JS 脚本 / Mock 规则 · 保存后整体生效")
	case "annotate":
		r, ok := c.store.Get(c.selectedID())
		if !ok {
			c.postMessage("请先选中一条会话再编辑备注")
			return
		}
		doc = annotationDoc{Note: r.Note, Tags: editorStrings(r.Tags)}
		e.kernelEditorInfo.SetText(fmt.Sprintf("备注 / 标签 JSON · #%d", r.ID))
	default:
		return
	}
	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		c.postMessage("生成编辑内容失败：" + err.Error())
		return
	}
	e.kernelEditor.SetValue(string(buf))
	c.kernelEditorMode = mode
	e.kernelEditor.SetPlaceholder(c.kernelEditorHint())
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) cancelKernelEditor() {
	c.kernelEditorMode = ""
	if c.tree != nil {
		c.tree.MarkDirty(c.tree.Root())
	}
}

func (c *Controller) saveKernelEditor() {
	e := c.ex
	if e == nil || c.kernelEditorMode == "" {
		return
	}
	text := e.kernelEditor.Value()
	switch c.kernelEditorMode {
	case "mitm-hosts":
		var doc mitmHostsDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("解密范围 JSON 有误：" + err.Error())
			return
		}
		allow, bypass := cleanDocStrings(doc.Allow), cleanDocStrings(doc.Bypass)
		c.proxy.SetMITMHosts(allow, bypass)
		c.postMessage(fmt.Sprintf("解密范围已更新：允许 %d · 绕过 %d",
			len(allow), len(bypass)))
	case "tools":
		var doc toolsDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("网络工具 JSON 有误：" + err.Error())
			return
		}
		c.proxy.SetTools(doc.NoCaching, doc.BlockCookies)
		c.postMessage(fmt.Sprintf("网络工具：%s", strings.Join(enabledToolNames(doc), " · ")))
	case "config":
		var doc capture.ProxyConfig
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("配置集 JSON 有误：" + err.Error())
			return
		}
		if err := c.proxy.ApplyConfig(doc); err != nil {
			c.postMessage("配置集未生效：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("配置集已生效：规则 %d · 断点 %d · 节流 %s",
			len(doc.Rules), len(doc.Breakpoints), throttlePresetLabel(c.proxy.Throttle())))
	case "upstream":
		var doc capture.UpstreamConfig
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("上游代理 JSON 有误：" + err.Error())
			return
		}
		if err := c.proxy.SetUpstream(doc); err != nil {
			c.postMessage("上游代理未生效：" + err.Error())
			return
		}
		c.probeUpstreamInBackground()
		c.postMessage(fmt.Sprintf("上游代理：%s %s · 绕过 %d",
			doc.Kind(), c.proxy.Upstream().ShortURL(), len(c.proxy.Upstream().Bypass)))
	case "tun":
		var doc tunDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("TUN 配置 JSON 有误：" + err.Error())
			return
		}
		cfg := capture.TUNConfig{
			Enabled: doc.Enabled, Name: doc.Name, Address: doc.Address,
			MTU: doc.MTU, DNS: cleanDocStrings(doc.DNS), Routes: cleanDocStrings(doc.Routes),
			Exclude: cleanDocStrings(doc.Exclude), Interface: doc.Interface,
			Inbound: doc.Inbound, Outbound: doc.Outbound, UDP: doc.UDP,
		}
		if err := c.proxy.SetTUN(cfg); err != nil {
			c.postMessage("TUN 配置未生效：" + err.Error())
			return
		}
		egress := c.proxy.Status().TUNEgress
		if egress == "" {
			egress = "未探测到（出站会被拒绝）"
		}
		c.postMessage(fmt.Sprintf("TUN 配置已保存：%s · 排除 %d · 规则 %d/%d · 出口 %s",
			cfg.Name, len(cfg.Exclude), len(cfg.Inbound), len(cfg.Outbound), egress))
	case "scripting":
		var doc scriptingDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("脚本 / Mock JSON 有误：" + err.Error())
			return
		}
		scripts, mocks, err := applyScriptingDoc(c.proxy, doc)
		if err != nil {
			c.postMessage("脚本 / Mock 未生效：" + err.Error())
			return
		}
		st := c.proxy.Scripts.Stats()
		c.postMessage(fmt.Sprintf("JS 脚本 %d 条（运行 %d 次 / 错误 %d） · Mock %d 条（命中 %d 次）",
			len(scripts), st.Runs, st.Errors, len(mocks), c.proxy.Mocks.Hits()))
	case "annotate":
		var doc annotationDoc
		if err := json.Unmarshal([]byte(text), &doc); err != nil {
			c.postMessage("备注 JSON 有误：" + err.Error())
			return
		}
		id := c.selectedID()
		tags := cleanDocStrings(doc.Tags)
		if !c.store.Annotate(id, strings.TrimSpace(doc.Note), tags) {
			c.postMessage("会话已不存在，备注未保存")
			return
		}
		c.loadedKey = ""
		c.postMessage(fmt.Sprintf("已保存 #%d 的备注 / 标签", id))
	default:
		return
	}
	c.cancelKernelEditor()
	c.refresh()
}

// toggleMITM is the GUI path for Proxy.EnableMITM / DisableMITM. Trusting the
// local CA remains the operator's decision: the guide is copied through the
// "复制代理 / CA 信息" menu entry, never installed automatically.
func (c *Controller) toggleMITM() {
	if c.proxy.MITMEnabled() {
		c.proxy.DisableMITM()
		c.postMessage("HTTPS 解密已关闭 · CONNECT 恢复隧道透传")
	} else {
		if err := c.proxy.EnableMITM(c.caDir); err != nil {
			c.postMessage("开启 HTTPS 解密失败：" + err.Error())
			return
		}
		fp := ""
		if ca := c.proxy.CA(); ca != nil {
			fp = ca.Fingerprint()
			if len(fp) > 12 {
				fp = fp[:12]
			}
		}
		c.postMessage("HTTPS 解密已开启 · CA " + fp + "（右键可复制完整引导）")
	}
	c.updateKernelState()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}

// updateKernelState surfaces the kernel getters that had no GUI reader:
// MITMEnabled, CA().Fingerprint, MITMHosts, SpoolDir and Breakpoints.Timeout.
func (c *Controller) updateKernelState() {
	e := c.ex
	if e == nil {
		return
	}
	mode := "隧道透传"
	if c.proxy.MITMEnabled() {
		mode = "已解密"
		e.mitmBtn.SetContent("关闭解密")
	} else {
		e.mitmBtn.SetContent("开启解密")
	}
	fp := "无 CA"
	if ca := c.proxy.CA(); ca != nil {
		fp = ca.Fingerprint()
		if len(fp) > 12 {
			fp = fp[:12]
		}
	}
	allow, bypass := c.proxy.MITMHosts()
	spool := c.proxy.SpoolDir()
	if spool == "" {
		spool = "未开启"
	}
	// Two short rows instead of one long one: at 2x DPI a single Text line
	// clipped after ~45 glyphs and lost the spool/scope information entirely.
	e.kernelStateText.SetText(fmt.Sprintf("HTTPS %s · CA %s · 断点 %s",
		mode, fp, c.proxy.Breakpoints.Timeout().Round(time.Millisecond)))
	// The state line has a hard 484pt budget; shorten the second tool name
	// so enabling both still shows the full state without an ellipsis.
	tools := "关闭"
	if names := c.proxy.Tools(); len(names) > 0 {
		for i := range names {
			if names[i] == capture.ToolBlockCookies {
				names[i] = "Cookie"
			}
		}
		tools = strings.Join(names, "/")
	}
	// At 2x DPI a long numeric throttle label plus the tool names overflowed
	// this single line and the Text widget truncated everything after "…".
	// The preset name keeps the same information in a fraction of the width.
	e.kernelStateText2.SetText(fmt.Sprintf("落盘 %s · 允许 %d / 绕过 %d · 节流 %s · 工具 %s",
		shorten(spool, 24), len(allow), len(bypass),
		throttlePresetLabel(c.proxy.Throttle()), tools))
	if e.throttleBtn != nil {
		e.throttleBtn.SetContent("节流：" + throttlePresetLabel(c.proxy.Throttle()))
	}
	c.updateProxyStatusText()
}

// probeUpstreamInBackground checks the chain off the GUI thread. The result
// is recorded in the kernel and picked up by kernelStateSignature on a later
// frame, so no widget is ever written from a goroutine.
func (c *Controller) probeUpstreamInBackground() {
	go func() {
		if err := c.proxy.ProbeUpstream(); err != nil {
			c.postMessage("上游不可达：" + shorten(err.Error(), 18))
			return
		}
		if c.proxy.Upstream().Enabled {
			c.postMessage("上游代理可达")
		}
	}()
}

// updateProxyStatusText renders the external chain's working state: kind,
// last TCP liveness probe and bypass count. Listener state/address are shown
// by the toolbar and bottom status line; this row has only ~242pt at 2x DPI.
func (c *Controller) updateProxyStatusText() {
	e := c.ex
	if e == nil || e.proxyStateText == nil {
		return
	}
	s := c.proxy.Status()
	chain := s.Upstream.Kind()
	if s.Upstream.Enabled {
		chain += " " + s.UpstreamState
	}
	// Listener state and address already occupy the toolbar and the bottom
	// status line; this row adds the chain's live state. It has a ~242pt
	// budget at 2x DPI, so avoid repeating them a third time.
	text := "上游 " + chain
	if n := len(s.Upstream.Bypass); n > 0 {
		text += fmt.Sprintf(" · 绕 %d", n)
	}
	// The row has a hard ~242pt budget at 2x DPI: only the short TUN state
	// label fits next to the chain info. Device/counters live in -proxy-status.
	if s.TUN.Enabled {
		text += " · TUN " + s.TUNState
	}
	if s.ServeError != "" {
		text = "已断开 · " + text
	}
	e.proxyStateText.SetText(text)
	// An enabled TUN config with no physical egress means the loop guard is
	// not installed: self-initiated dials are refused until it is configured.
	guardMissing := s.TUN.Enabled && s.TUNEgress == ""
	if s.ServeError != "" || s.UpstreamState == "不可达" || s.TUNState == "异常" || guardMissing {
		e.proxyStateText.SetColor(redClr)
	} else {
		e.proxyStateText.SetColor(textMuted)
	}
}

// throttlePresetLabel names the active preset when it matches one, and falls
// back to the numeric label for a custom latency/bandwidth combination.
func throttlePresetLabel(t capture.Throttle) string {
	for _, p := range capture.ThrottlePresets {
		if p.Value == t {
			return p.Label
		}
	}
	return t.Label()
}

// CycleThrottle walks the named network conditions. The kernel is the single
// source of truth: the button label is derived from Throttle(), so an
// external (CLI or test) change is picked up by the per-frame state sync.
// CycleFilterPreset applies the next saved query from the config set. The
// config JSON editor is the editing surface; this button is the one-click
// runtime surface for switching between them.
func (c *Controller) CycleFilterPreset() {
	presets := c.proxy.FilterPresets()
	if len(presets) == 0 {
		c.postMessage("配置集中还没有筛选预设，可在「配置集」里添加 filters")
		return
	}
	idx := -1
	for i, p := range presets {
		if p.Query == strings.TrimSpace(c.query) {
			idx = i
			break
		}
	}
	next := presets[(idx+1)%len(presets)]
	c.setQuery(next.Query)
	c.postMessage("筛选预设：" + next.Name)
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) CycleThrottle() {
	current := c.proxy.Throttle()
	idx := 0
	for i, p := range capture.ThrottlePresets {
		if p.Value == current {
			idx = i
			break
		}
	}
	next := capture.ThrottlePresets[(idx+1)%len(capture.ThrottlePresets)]
	if err := c.proxy.SetThrottle(next.Value); err != nil {
		c.postMessage("节流设置失败：" + err.Error())
		return
	}
	c.updateKernelState()
	c.postMessage("网络节流：" + next.Label)
}

// RunExportConfig / RunImportConfig are the portable counterpart of the
// in-place config JSON editor: a preset can be saved once and applied on
// another machine (or by -import-config) without editing a long document.
func (c *Controller) RunExportConfig() {
	if err := c.proxy.ExportConfig(c.configFile); err != nil {
		c.postMessage("导出配置集失败：" + err.Error())
		return
	}
	c.postMessage("已导出配置集 " + c.configFile)
}

func (c *Controller) RunImportConfig() {
	if err := c.proxy.ImportConfig(c.configFile); err != nil {
		c.postMessage("加载配置集失败：" + err.Error())
		return
	}
	c.updateKernelState()
	c.refreshExtras()
	c.postMessage("已加载配置集 " + c.configFile)
}

// RunRestoreJSON / RunRestoreHAR expose the kernel's replace-on-import
// semantics. The existing "导入会话 JSON" / "导入 HAR" actions append; these
// replace the whole session list after the file has been parsed successfully.
func (c *Controller) RunRestoreJSON() {
	path := c.sessionFile
	c.replaceAction(fmt.Sprintf("已替换导入 %s", path), func() (int, error) {
		return c.store.Restore(path)
	})
}

func (c *Controller) RunRestoreHAR() {
	path := c.harFile
	c.replaceAction(fmt.Sprintf("已替换导入 HAR %s", path), func() (int, error) {
		return c.store.RestoreHAR(path)
	})
}

func (c *Controller) replaceAction(okPrefix string, fn func() (int, error)) {
	go func() {
		n, err := fn()
		if err != nil {
			c.postMessage("替换导入失败：" + err.Error())
			return
		}
		// No GUI-thread state here: Store.Restore/RestoreHAR signal Changed(),
		// and Layout()/refresh() recompute loadedKey on the main thread. Writing
		// it from this goroutine raced with refresh() under -race.
		c.postMessage(fmt.Sprintf("%s（%d 条会话）", okPrefix, n))
	}()
}

// RunFlushAutoSave exposes Store.FlushAutoSave: the debounced writer normally
// commits within 200ms, but an operator closing the app or handing the log to
// someone else needs a durable file at a known point.
func (c *Controller) RunFlushAutoSave() {
	if !c.autoSaveEnabled() {
		c.postMessage("请先开启自动保存")
		return
	}
	go func() {
		if err := c.store.FlushAutoSave(); err != nil {
			c.postMessage("立即保存失败：" + err.Error())
			return
		}
		c.postMessage(fmt.Sprintf("已立即保存（第 %d 次写入）", c.store.AutoSaveWrites()))
	}()
}

// CopyCAPEM gives clients the certificate bytes to import into their trust
// store. CAPath() only names a file on this machine, which is useless when
// the client runs in a VM, container or another device.
func (c *Controller) CopyCAPEM() {
	ca := c.proxy.CA()
	if ca == nil {
		c.postMessage("请先开启 HTTPS 解密再复制 CA 证书")
		return
	}
	c.copyText(string(ca.CACertPEM()), "CA 证书 PEM")
}

// kernelEditorHint returns the placeholder for the current editor mode. It is
// separate from the info caption so tests and users see the exact shape.
func (c *Controller) kernelEditorHint() string {
	switch c.kernelEditorMode {
	case "mitm-hosts":
		return mitmHostsHint
	case "annotate":
		return annotateHint
	case "tools":
		return toolsHint
	case "config":
		return configHint
	case "upstream":
		return upstreamHint
	case "tun":
		return tunHint
	case "scripting":
		return scriptingHint
	default:
		return ""
	}
}

func editorScripts(in []capture.ScriptRule) []capture.ScriptRule {
	if in == nil {
		return []capture.ScriptRule{}
	}
	return in
}

func editorMocks(in []capture.MockRule) []capture.MockRule {
	if in == nil {
		return []capture.MockRule{}
	}
	return in
}

// applyScriptingDoc validates both halves before touching live state, then
// installs scripts followed by mocks. A failed second write rolls the first
// back to the exact list it replaced (the kernel's Replace is atomic).
func applyScriptingDoc(p *capture.Proxy, doc scriptingDoc) ([]capture.ScriptRule, []capture.MockRule, error) {
	for i := range doc.Scripts {
		if err := doc.Scripts[i].Validate(); err != nil {
			return nil, nil, fmt.Errorf("第 %d 条脚本无效：%w", i+1, err)
		}
	}
	for i := range doc.Mocks {
		if err := doc.Mocks[i].Validate(); err != nil {
			return nil, nil, fmt.Errorf("第 %d 条 mock 无效：%w", i+1, err)
		}
	}
	prev := p.Scripts.List()
	if err := p.Scripts.Replace(doc.Scripts); err != nil {
		return nil, nil, err
	}
	if err := p.Mocks.Replace(doc.Mocks); err != nil {
		_ = p.Scripts.Replace(prev)
		return nil, nil, err
	}
	return p.Scripts.List(), p.Mocks.List(), nil
}

func enabledToolNames(doc toolsDoc) []string {
	var out []string
	if doc.NoCaching {
		out = append(out, capture.ToolNoCaching)
	}
	if doc.BlockCookies {
		out = append(out, capture.ToolBlockCookies)
	}
	if len(out) == 0 {
		out = append(out, "全部关闭")
	}
	return out
}

// cleanDocStrings drops empty entries before handing them to the kernel; a
// trailing comma in a JSON array is easy to leave behind when editing by hand.
func cleanDocStrings(in []string) []string {
	out := make([]string, 0, len(in))
	for _, v := range in {
		if s := strings.TrimSpace(v); s != "" {
			out = append(out, s)
		}
	}
	return out
}
