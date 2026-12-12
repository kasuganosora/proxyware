package panel

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/kasuganosora/ui/widget"

	"proxyware/capture"
)

// syncRowSelection keeps a Table's index-based highlight aligned with the
// stable kernel ID the controller selected. applySelection() marks the tree
// dirty on every call, so skip it when the highlight is already correct.
func syncRowSelection(table *widget.Table, idx int) {
	want := []int{}
	if idx >= 0 {
		want = append(want, idx)
	}
	got := table.SelectedRows()
	same := len(got) == len(want)
	if same {
		for i := range got {
			if got[i] != want[i] {
				same = false
				break
			}
		}
	}
	if same {
		return
	}
	if idx >= 0 {
		table.SetSelectedRows(want)
	} else {
		table.ClearSelection()
	}
}

// kernelDiagnostics appends the protocol-level information introduced by
// MITM, rules, breakpoints and WebSocket capture to the plain-text inspector.
// It deliberately lives at the end of the existing request/response text so
// the JSON highlighter's body-start offset stays valid.
func kernelDiagnostics(r *capture.Record, request bool) string {
	var b strings.Builder
	if r == nil {
		return ""
	}
	proto := r.ProtocolLabel()
	mitm := ""
	if r.MITM {
		mitm = " · 已解密"
	}
	if proto != "HTTP/1.1" || r.MITM {
		fmt.Fprintf(&b, "\n\n── 协议 ──\n%s%s\n", proto, mitm)
		// The MIME type is the same value type:/mime: filters match, so the
		// inspector and the filter bar cannot disagree about a session.
		if ct := r.ContentTypeLabel(); ct != "" {
			fmt.Fprintf(&b, "类型：%s\n", ct)
		}
	}
	if len(r.Tools) > 0 {
		if b.Len() == 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "── 网络工具 ──\n%s\n", strings.Join(r.Tools, " · "))
	}
	if len(r.RuleHits) > 0 || r.Breakpoint != "" {
		if b.Len() == 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "── 规则与断点 ──\n")
		if len(r.RuleHits) > 0 {
			fmt.Fprintf(&b, "命中：%s\n", strings.Join(r.RuleHits, " · "))
		}
		if r.Breakpoint != "" {
			fmt.Fprintf(&b, "断点：%s\n", r.Breakpoint)
		}
	}
	// Source, ClientAddr and ReplayOf are kernel-only provenance until this
	// point: ReplayLabel reached the search index but neither field was
	// visible in any inspector panel, and an ordinary replay session looked
	// exactly like a captured one.
	// Ordinary captures stay quiet: a plain HTTP/1.1 session should not get
	// a diagnostic section just for being captured. Replays, MITM and imports
	// are the sources an operator needs to tell apart.
	ordinary := r.Source == "" || r.Source == "proxy" || r.Source == "capture"
	if !ordinary || r.ClientAddr != "" || r.ReplayOf > 0 {
		if b.Len() == 0 {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "── 会话来源 ──\n")
		if !ordinary {
			fmt.Fprintf(&b, "捕获来源：%s\n", r.Source)
		}
		if r.ClientAddr != "" {
			fmt.Fprintf(&b, "客户端：%s\n", r.ClientAddr)
		}
		if r.ReplayOf > 0 {
			fmt.Fprintf(&b, "回放来源：%s\n", r.ReplayLabel())
		}
	}
	if r.Note != "" || len(r.Tags) > 0 || r.Pinned {
		pin := ""
		if r.Pinned {
			pin = " · 已置顶（清空保留）"
		}
		fmt.Fprintf(&b, "备注：%s · 标签：%s%s\n", r.Note, strings.Join(r.Tags, ", "), pin)
	}
	if r.BodyPath != "" {
		fmt.Fprintf(&b, "完整响应体已落盘：%s\n", r.BodyPath)
	}
	if t := r.Timing; t != nil {
		if b.Len() > 0 {
			b.WriteString("\n")
		} else {
			b.WriteString("\n\n")
		}
		fmt.Fprintf(&b, "── 时序 (ms) ──\n")
		if t.Reused {
			b.WriteString("连接：复用已有连接（本次无 DNS / TCP / TLS 握手）\n")
		}
		fmt.Fprintf(&b, "DNS %.1f · TCP %.1f · TLS %.1f\n", t.DNS, t.Connect, t.TLS)
		fmt.Fprintf(&b, "发送 %.1f · 等待 %.1f · 接收 %.1f\n", t.Send, t.Wait, t.Receive)
		fmt.Fprintf(&b, "首字节 %.1f · 合计 %.1f\n", t.TTFB(), t.Total())
	}
	var cookies []capture.Cookie
	if request {
		cookies = r.RequestCookies()
	} else {
		cookies = r.ResponseCookies()
	}
	if len(cookies) > 0 {
		fmt.Fprintf(&b, "\n── Cookies (%d) ──\n", len(cookies))
		for _, ck := range cookies {
			attrs := make([]string, 0, 4)
			if ck.Path != "" {
				attrs = append(attrs, "path="+ck.Path)
			}
			if ck.Domain != "" {
				attrs = append(attrs, "domain="+ck.Domain)
			}
			if ck.HttpOnly {
				attrs = append(attrs, "HttpOnly")
			}
			if ck.Secure {
				attrs = append(attrs, "Secure")
			}
			line := fmt.Sprintf("%s=%s", ck.Name, ck.Value)
			if len(attrs) > 0 {
				line += "  [" + strings.Join(attrs, " ") + "]"
			}
			b.WriteString(line + "\n")
		}
	}
	if len(r.Frames) > 0 && !request {
		fmt.Fprintf(&b, "\n── WebSocket 帧 (%d) ──\n", len(r.Frames))
		for _, f := range r.Frames {
			mark := ""
			if f.Injected {
				mark = " [注入]"
			}
			fmt.Fprintf(&b, "#%-2d %-6s %-5s fin=%v %5dB  %s%s\n",
				f.Seq, f.Direction, frameOpcode(f.Opcode), f.Fin, f.Length,
				shorten(f.Payload, 48), mark)
		}
	}
	return b.String()
}

func frameOpcode(op byte) string {
	switch op {
	case 0x1:
		return "TEXT"
	case 0x2:
		return "BIN"
	case 0x8:
		return "CLOSE"
	case 0x9:
		return "PING"
	case 0xA:
		return "PONG"
	default:
		return fmt.Sprintf("0x%X", op)
	}
}

// formatPendingBreak renders a paused exchange into an editable key/value
// document. Keeping it plain text means TextArea needs no new widget type.
func formatPendingBreak(p capture.PendingBreak) string {
	var b strings.Builder
	fmt.Fprintf(&b, "METHOD: %s\n", p.Method)
	fmt.Fprintf(&b, "URL: %s\n", p.URL)
	// Only a response pause has a status line. Printing "STATUS: 0" and an
	// empty REASON for a request pause looks like a broken form and tempts the
	// operator into editing fields that do not exist on this half.
	if p.Phase == "response" {
		fmt.Fprintf(&b, "STATUS: %d\n", p.Status)
		fmt.Fprintf(&b, "REASON: %s\n", p.Reason)
	}
	for _, h := range p.Headers {
		fmt.Fprintf(&b, "%s: %s\n", h.Key, h.Value)
	}
	b.WriteString("\n")
	b.WriteString(p.Body)
	return b.String()
}

// splitBreakDocument separates the key/value head from the body at the first
// blank line. The parser and the "was the body edited" check must share this
// exact boundary: comparing the whole document instead would mark a
// header-only edit as a body edit and replace the original streaming body
// with the editor's text preview.
func splitBreakDocument(text string) (head, body string) {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	head, body, found := strings.Cut(text, "\n\n")
	if !found {
		return text, ""
	}
	return head, body
}

// parseBreakEdit reads that document back. BodyEdited is deliberately not
// derived here; resolveSelectedPending compares only the body section.
func parseBreakEdit(text string) capture.BreakEdit {
	head, body := splitBreakDocument(text)
	edit := capture.BreakEdit{}
	for _, line := range strings.Split(head, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		key, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key, value = strings.TrimSpace(key), strings.TrimSpace(value)
		switch strings.ToUpper(key) {
		case "METHOD":
			edit.Method = value
		case "URL":
			edit.URL = value
		case "STATUS":
			if n, err := strconv.Atoi(value); err == nil {
				edit.Status = n
			}
		case "REASON":
			edit.Reason = value
		default:
			edit.Headers = append(edit.Headers, capture.Header{Key: key, Value: value})
		}
	}
	edit.Body = []byte(body)
	return edit
}

// refreshKernelViews fills the rules and paused views from the live kernel
// objects. It is called from refreshExtras(), which runs on the GUI thread.
func (c *Controller) refreshKernelViews() {
	e := c.ex
	if e == nil || e.rulesTable == nil || e.pausedTable == nil {
		return
	}
	switch c.view {
	case "rules":
		rules := c.proxy.Rules.List()
		e.ruleIDs = e.ruleIDs[:0]
		rows := make([][]string, 0, len(rules))
		enabled := 0
		for _, r := range rules {
			state := "停用"
			if r.Enabled {
				state = "启用"
				enabled++
			}
			match := r.Match.Host
			if r.Match.Path != "" {
				if match != "" {
					match += " "
				}
				match += r.Match.Path
			}
			e.ruleIDs = append(e.ruleIDs, r.ID)
			rows = append(rows, []string{shorten(r.Name, 12), string(r.Kind), state, shorten(match, 24)})
		}
		e.rulesTable.SetRows(rows)
		// e.ruleSelected is a stable rule ID while the Table highlights a row
		// index. Re-resolve it after every kernel list change: removing or
		// reordering a rule otherwise leaves the highlight on a different
		// rule (or nowhere) while the buttons still act on the old ID.
		idx := -1
		if e.ruleSelected != "" {
			for i, id := range e.ruleIDs {
				if id == e.ruleSelected {
					idx = i
					break
				}
			}
		}
		if idx < 0 {
			e.ruleSelected = ""
		}
		syncRowSelection(e.rulesTable, idx)
		e.rulesInfo.SetText(fmt.Sprintf("规则 %d 条 · 启用 %d · 点击行后切换", len(rules), enabled))
	case "paused":
		pending := c.proxy.Breakpoints.PendingList()
		e.pausedIDs = e.pausedIDs[:0]
		rows := make([][]string, 0, len(pending))
		for _, p := range pending {
			e.pausedIDs = append(e.pausedIDs, p.ID)
			rows = append(rows, []string{
				fmt.Sprintf("#%d", p.RecordID), p.Phase, p.Method,
				shorten(p.URL, 30), shorten(p.RuleName, 12),
			})
		}
		e.pausedTable.SetRows(rows)
		if len(pending) == 0 {
			e.pausedInfo.SetText("没有暂停的请求 · 在「规则」视图外配置断点规则")
			if e.pausedEditorKey != "" {
				e.pausedEditor.SetValue("")
				e.pausedEditorOriginal = ""
				e.pausedEditorKey = ""
			}
			e.pausedSelected = ""
			syncRowSelection(e.pausedTable, -1)
			return
		}
		// Select the first still-pending exchange; never overwrite an editor
		// the operator is typing into unless the selection actually changed.
		selected := e.pausedSelected
		found := false
		for _, p := range pending {
			if p.ID == selected {
				found = true
				break
			}
		}
		if !found {
			selected = pending[0].ID
			for _, p := range pending {
				if p.ID == selected {
					e.loadPendingEditor(p)
				}
			}
		}
		idx := -1
		for i, id := range e.pausedIDs {
			if id == selected {
				idx = i
				break
			}
		}
		syncRowSelection(e.pausedTable, idx)
		e.pausedInfo.SetText(fmt.Sprintf("暂停 %d 个 · 选中 %s · 编辑后放行或丢弃",
			len(pending), shorten(selected, 14)))
	case "ws":
		c.refreshWSInjectView()
	}
}

func (e *extras) loadPendingEditor(p capture.PendingBreak) {
	text := formatPendingBreak(p)
	e.pausedEditor.SetValue(text)
	e.pausedEditorOriginal = text
	e.pausedEditorKey = p.ID
	e.pausedSelected = p.ID
}

// resolveSelectedPending applies the editor text and releases one exchange.
func (c *Controller) resolveSelectedPending(action capture.BreakAction) {
	e := c.ex
	if e == nil || e.pausedSelected == "" {
		c.postMessage("没有选中的暂停请求")
		return
	}
	edit := capture.BreakEdit{}
	if action == capture.BreakContinue {
		text := e.pausedEditor.Value()
		edit = parseBreakEdit(text)
		// Only a change inside the body section may replace the streaming
		// body. A header-only edit must leave the original bytes intact.
		_, originalBody := splitBreakDocument(e.pausedEditorOriginal)
		edit.BodyEdited = string(edit.Body) != originalBody
	}
	if !c.proxy.Breakpoints.Resolve(e.pausedSelected, action, edit) {
		c.postMessage("该请求已超时放行")
	}
	e.pausedEditorKey = ""
	e.pausedSelected = ""
	verb := "已放行"
	if action == capture.BreakDrop {
		verb = "已丢弃"
	}
	c.postMessage(verb + "暂停请求")
	c.refresh()
}
