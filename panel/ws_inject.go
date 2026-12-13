package panel

import (
	"fmt"
	"strings"

	"proxyware/capture"
)

// The WS view has two ways to inject a frame: an imperative send box for a
// selected live session, and declarative rules that also round-trip through
// ProxyConfig. Both go through the kernel injection API: the kernel owns the
// relay output and its frame lock, so the GUI thread never touches the socket.

func wsDirectionLabel(dir string) string {
	if dir == "server" {
		return "服务端"
	}
	return "客户端"
}

// refreshWSInjectView mirrors the kernel rule list and the selected session
// into the WS view. It runs on the GUI thread from refreshExtras(), like the
// rules and paused views.
func (c *Controller) refreshWSInjectView() {
	e := c.ex
	if e == nil || e.wsRulesTable == nil {
		return
	}
	rules := c.proxy.WSFrameRules()
	e.wsRuleIDs = e.wsRuleIDs[:0]
	rows := make([][]string, 0, len(rules))
	for _, r := range rules {
		name := r.Name
		if name == "" {
			name = "未命名"
		}
		host := r.Host
		if host == "" {
			host = "全部主机"
		}
		dir := r.Direction
		if r.Once {
			dir += "·单次"
		}
		e.wsRuleIDs = append(e.wsRuleIDs, name)
		rows = append(rows, []string{
			shorten(name, 12), shorten(host, 18), dir, shorten(r.Payload, 30),
		})
	}
	e.wsRulesTable.SetRows(rows)
	if e.wsRulePick >= len(rows) {
		e.wsRulePick = -1
	}
	syncRowSelection(e.wsRulesTable, e.wsRulePick)

	target := "未选中会话"
	if id := c.selectedID(); id > 0 {
		target = fmt.Sprintf("#%d", id)
	}
	e.wsInfo.SetText(fmt.Sprintf("注入规则 %d 条 · 目标 %s · 方向 %s",
		len(rules), target, wsDirectionLabel(e.wsDir)))
}

func (c *Controller) toggleWSDirection() {
	e := c.ex
	if e == nil {
		return
	}
	if e.wsDir == "client" {
		e.wsDir = "server"
	} else {
		e.wsDir = "client"
	}
	e.wsDirection.SetContent("方向：" + wsDirectionLabel(e.wsDir))
	c.refreshWSInjectView()
	c.tree.MarkDirty(c.tree.Root())
}

// selectedIsWebSocket keeps the send box from queueing a frame on an ordinary
// HTTP record: no relay drains such a queue, so it would linger until shutdown.
func (c *Controller) selectedIsWebSocket() bool {
	if c.selected < 0 || c.selected >= len(c.records) {
		return false
	}
	r := c.records[c.selected]
	return r.Proto == "WebSocket" || len(r.Frames) > 0
}

func (c *Controller) sendWSFrameFromGUI() {
	e := c.ex
	if e == nil {
		return
	}
	payload := e.wsPayload.Value()
	if strings.TrimSpace(payload) == "" {
		c.postMessage("请先输入帧内容")
		return
	}
	id := c.selectedID()
	if id <= 0 {
		c.postMessage("请先选中 WS 会话")
		return
	}
	if !c.selectedIsWebSocket() {
		c.postMessage("选中的不是 WebSocket 会话")
		return
	}
	if err := c.proxy.InjectWSFrame(id, e.wsDir, payload); err != nil {
		c.postMessage("注入失败：" + err.Error())
		return
	}
	c.postMessage(fmt.Sprintf("已发送 WS 帧到 #%d", id))
	c.refreshWSInjectView()
}

// saveWSFrameRuleFromGUI turns the send box into a once-only rule scoped to
// the selected host. Once=true matters: a long-lived socket otherwise repeats
// the frame before every forwarded peer frame.
func (c *Controller) saveWSFrameRuleFromGUI() {
	e := c.ex
	if e == nil {
		return
	}
	payload := e.wsPayload.Value()
	if strings.TrimSpace(payload) == "" {
		c.postMessage("请先输入帧内容")
		return
	}
	var host string
	if c.selected >= 0 && c.selected < len(c.records) {
		host = c.records[c.selected].Host
	}
	rule := capture.WSFrameRule{
		Name:      "GUI " + shorten(payload, 12),
		Host:      host,
		Direction: e.wsDir,
		Opcode:    1,
		Payload:   payload,
		Once:      true,
	}
	if err := rule.Validate(); err != nil {
		c.postMessage("无法保存规则：" + err.Error())
		return
	}
	rules := append(c.proxy.WSFrameRules(), rule)
	if err := c.proxy.SetWSFrameRules(rules); err != nil {
		c.postMessage("无法保存规则：" + err.Error())
		return
	}
	c.postMessage("已保存注入规则")
	c.refreshWSInjectView()
	c.updateStatus()
}

func (c *Controller) deleteWSFrameRuleFromGUI() {
	e := c.ex
	if e == nil {
		return
	}
	rules := c.proxy.WSFrameRules()
	if e.wsRulePick < 0 || e.wsRulePick >= len(rules) {
		c.postMessage("请先点选一条规则")
		return
	}
	out := append(append([]capture.WSFrameRule(nil), rules[:e.wsRulePick]...),
		rules[e.wsRulePick+1:]...)
	if err := c.proxy.SetWSFrameRules(out); err != nil {
		c.postMessage("无法删除规则：" + err.Error())
		return
	}
	e.wsRulePick = -1
	c.postMessage("已删除注入规则")
	c.refreshWSInjectView()
	c.updateStatus()
}
