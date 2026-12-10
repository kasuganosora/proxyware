package panel

import (
	"encoding/json"
	"fmt"

	localcapture "proxyware/capture"
)

// Breakpoint rules have no list view of their own (the paused view is already
// full), so the whole list is edited as one JSON array. Adding, editing and
// removing a rule all become edits to the same document.
const breakEditorTemplate = `[
  {
    "name": "暂停写请求",
    "enabled": true,
    "phase": "request",
    "host": "",
    "path": "/api",
    "method": "POST",
    "headers": {},
    "body": "",
    "regex": false,
    "negate": false
  }
]`

const breakEditorHint = "断点规则 JSON 数组 · request / response / both"

func parseBreakDocuments(text string) ([]localcapture.BreakpointRule, error) {
	var rules []localcapture.BreakpointRule
	if err := json.Unmarshal([]byte(text), &rules); err != nil {
		return nil, fmt.Errorf("JSON 解析失败: %w", err)
	}
	if rules == nil {
		return nil, fmt.Errorf("需要规则数组，不能是 null")
	}
	seen := map[string]bool{}
	for i := range rules {
		if err := rules[i].Validate(); err != nil {
			return nil, fmt.Errorf("第 %d 条: %w", i+1, err)
		}
		if rules[i].ID != "" {
			if seen[rules[i].ID] {
				return nil, fmt.Errorf("第 %d 条 id 重复", i+1)
			}
			seen[rules[i].ID] = true
		}
	}
	return rules, nil
}

// syncBreakRules applies the document as a diff against the live list. Rules
// that vanished are removed; rules with an id are replaced; new entries get an
// id from Upsert. A failed step leaves the manager partially updated, which
// is reported to the operator instead of being silently ignored.
func (c *Controller) syncBreakRules(rules []localcapture.BreakpointRule) error {
	m := c.proxy.Breakpoints
	want := make(map[string]bool, len(rules))
	for _, r := range rules {
		if r.ID != "" {
			want[r.ID] = true
		}
	}
	for _, cur := range m.List() {
		if !want[cur.ID] {
			if _, err := m.Remove(cur.ID); err != nil {
				return err
			}
		}
	}
	for _, r := range rules {
		if _, err := m.Upsert(r); err != nil {
			return err
		}
	}
	return nil
}

func (c *Controller) openBreakEditor() {
	e := c.ex
	if e == nil || e.ruleEditor == nil {
		return
	}
	text := breakEditorTemplate
	if rules := c.proxy.Breakpoints.List(); len(rules) > 0 {
		if b, err := json.MarshalIndent(rules, "", "  "); err == nil {
			text = string(b)
		}
	}
	e.ruleEditor.SetValue(text)
	e.ruleEditorInfo.SetText(breakEditorHint)
	c.ruleEditorOpen = false
	c.ruleEditingID = ""
	c.breakEditorOpen = true
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) saveBreakEditor() {
	e := c.ex
	rules, err := parseBreakDocuments(e.ruleEditor.Value())
	if err != nil {
		c.postMessage("断点规则无效：" + shorten(err.Error(), 20))
		return
	}
	if err := c.syncBreakRules(rules); err != nil {
		c.postMessage("保存失败：" + shorten(err.Error(), 20))
		return
	}
	c.cancelEditor()
	c.postMessage(fmt.Sprintf("断点规则 %d 条已保存", len(rules)))
	c.refreshExtras()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}
