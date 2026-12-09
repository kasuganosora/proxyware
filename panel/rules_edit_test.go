package panel

import (
	"strings"
	"testing"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	"github.com/kasuganosora/ui/layout"
	localcapture "proxyware/capture"
)

func clickButton(t *testing.T, c *Controller, id core.ElementID) {
	t.Helper()
	core.NewDispatcher(c.tree).Dispatch(id, &event.Event{
		Type: event.MouseClick, Button: event.MouseButtonLeft,
	})
}

// The rules view could only toggle a rule; removing one meant editing the
// JSON file by hand and restarting. Wire the button to RuleSet.Remove so the
// same persisted path is used.
func TestDeleteSelectedRule(t *testing.T) {
	c := newKernelController(t)
	dir := t.TempDir()
	if err := c.proxy.Rules.SetPath(dir + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	r, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: "屏蔽广告", Enabled: true, Kind: localcapture.RuleBlock,
		Match: localcapture.RuleMatch{Path: "/ads"}, Status: 403,
	})
	if err != nil {
		t.Fatalf("upsert: %v", err)
	}
	if _, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: "保留规则", Enabled: true, Kind: localcapture.RuleRewrite,
		Match: localcapture.RuleMatch{Path: "/keep"},
	}); err != nil {
		t.Fatalf("upsert second: %v", err)
	}
	c.setView("rules")
	c.refreshExtras()
	drainMessages(c)
	// A button that is not attached/absolute would still have a click handler
	// (and pass purely logical assertions) while never being drawn.
	attached := false
	for _, w := range c.ex.all {
		if w.ElementID() == c.ex.ruleDelete.ElementID() {
			attached = true
		}
	}
	if !attached {
		t.Fatal("delete button is not attached to the widget tree")
	}
	if pos := c.ex.ruleDelete.Style().Position; pos != layout.PositionAbsolute {
		t.Errorf("delete button position = %v, want absolute", pos)
	}
	c.ex.ruleSelected = r.ID

	clickButton(t, c, c.ex.ruleDelete.ElementID())

	if got := c.proxy.Rules.List(); len(got) != 1 || got[0].Name != "保留规则" {
		t.Fatalf("rules after delete = %+v, want only 保留规则", got)
	}
	if c.ex.ruleSelected != "" {
		t.Errorf("selection not cleared: %q", c.ex.ruleSelected)
	}
	if msg := lastMessage(c); msg != "规则已删除" {
		t.Errorf("message = %q", msg)
	}
	if got := c.ex.rulesTable.RowCount(); got != 1 {
		t.Errorf("table shows %d rows after delete", got)
	}
	if n := len(c.ex.ruleIDs); n != 1 {
		t.Errorf("ruleIDs = %d, want 1", n)
	}
	if !strings.Contains(c.statusText.Text(), "规则 1") {
		t.Errorf("status line not refreshed: %q", c.statusText.Text())
	}
	// The removal must survive a reload from the persisted file.
	reloaded := localcapture.NewRuleSet()
	if err := reloaded.SetPath(dir + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || got[0].Name != "保留规则" {
		t.Errorf("persisted rules = %+v", got)
	}
}

func TestDeleteRuleWithoutSelectionPostsHint(t *testing.T) {
	c := newKernelController(t)
	c.setView("rules")
	drainMessages(c)
	clickButton(t, c, c.ex.ruleDelete.ElementID())
	if msg := lastMessage(c); msg != "请先点选一条规则" {
		t.Errorf("message = %q, want a selection hint", msg)
	}
}
