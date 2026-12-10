package panel

import (
	"encoding/json"
	"fmt"

	localcapture "proxyware/capture"
)

// The rule editor is a JSON document rather than a stack of conditional form
// fields: Rule has four kinds with disjoint fields, and a document exposes all
// of them without needing new widget types or a form builder. It shares the
// rules view rectangle, so no extra tab (and no extra CSS geometry) is needed.
const ruleEditorTemplate = `{
  "name": "新规则",
  "enabled": true,
  "kind": "block",
  "match": {
    "host": "", "path": "", "method": "",
    "headers": {}, "body": "",
    "regex": false, "negate": false
  },
  "status": 403,
  "body": "blocked by Proxyware"
}`

// The text shaper measures glyph advances in physical pixels at 2x DPI, so
// the effective width is about half the 484pt inspector column. A hint that
// listed every field name was clipped mid-word in the real Metal frame.
const ruleEditorHint = "规则 JSON · 支持响应重写"

// parseRuleDocument is deliberately strict: Rule.Validate rejects kinds and
// parameters that would otherwise create a rule that looks active but never
// fires. Unknown JSON keys are ignored so a stale field cannot break an edit.
func parseRuleDocument(text string) (localcapture.Rule, error) {
	var r localcapture.Rule
	if err := json.Unmarshal([]byte(text), &r); err != nil {
		return localcapture.Rule{}, fmt.Errorf("JSON 解析失败: %w", err)
	}
	if err := r.Validate(); err != nil {
		return localcapture.Rule{}, err
	}
	return r, nil
}

func (c *Controller) openRuleEditor(id string) {
	e := c.ex
	if e == nil || e.ruleEditor == nil {
		return
	}
	c.ruleEditingID = id
	c.ruleEditorOpen = true
	c.breakEditorOpen = false
	if id == "" {
		e.ruleEditor.SetValue(ruleEditorTemplate)
		e.ruleEditorInfo.SetText(ruleEditorHint)
	} else {
		found := false
		for _, r := range c.proxy.Rules.List() {
			if r.ID == id {
				if b, err := json.MarshalIndent(r, "", "  "); err == nil {
					e.ruleEditor.SetValue(string(b))
					found = true
				}
				break
			}
		}
		if !found {
			c.postMessage("规则已不存在")
			c.cancelEditor()
			return
		}
		e.ruleEditorInfo.SetText(fmt.Sprintf("编辑 %s · 保存后立即生效", id))
	}
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) saveRuleEditor() {
	e := c.ex
	if e == nil {
		return
	}
	if c.breakEditorOpen {
		c.saveBreakEditor()
		return
	}
	if !c.ruleEditorOpen {
		return
	}
	r, err := parseRuleDocument(e.ruleEditor.Value())
	if err != nil {
		c.postMessage("规则无效：" + shorten(err.Error(), 24))
		return
	}
	// Editing must not turn into an insert just because the document's id
	// field was changed; the row the user clicked is the identity.
	if c.ruleEditingID != "" {
		r.ID = c.ruleEditingID
	} else {
		r.ID = ""
	}
	saved, err := c.proxy.Rules.Upsert(r)
	if err != nil {
		c.postMessage("保存失败：" + shorten(err.Error(), 24))
		return
	}
	c.cancelEditor()
	e.ruleSelected = saved.ID
	c.postMessage("已保存：" + shorten(saved.Name, 16))
	c.refreshExtras()
	c.updateStatus()
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) cancelEditor() {
	c.ruleEditorOpen = false
	c.ruleEditingID = ""
	c.breakEditorOpen = false
	c.kernelEditorMode = ""
	if c.tree != nil {
		c.tree.MarkDirty(c.tree.Root())
	}
}
