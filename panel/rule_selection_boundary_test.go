package panel

import (
	"testing"

	localcapture "proxyware/capture"
)

func addTestRule(t *testing.T, c *Controller, name string) string {
	t.Helper()
	r, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: name, Enabled: true, Kind: localcapture.RuleBlock,
		Match: localcapture.RuleMatch{Path: "/" + name}, Status: 403,
	})
	if err != nil {
		t.Fatal(err)
	}
	return r.ID
}

// RuleSet owns stable IDs; the rules Table highlights row indices. Removing a
// rule from the kernel must remap the highlight to the same rule, and removing
// the selected rule must clear both sides of the boundary.
func TestRuleSelectionFollowsKernelRuleSet(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.setView("rules")
	a := addTestRule(t, c, "alpha")
	b := addTestRule(t, c, "bravo")
	c.refreshExtras()
	c.ex.ruleSelected = b
	c.refreshExtras()
	if got := c.ex.rulesTable.SelectedRows(); len(got) != 1 || got[0] != 1 {
		t.Fatalf("selected rule highlight = %v, want [1]", got)
	}
	if _, err := c.proxy.Rules.Remove(a); err != nil {
		t.Fatal(err)
	}
	c.refreshExtras()
	if c.ex.ruleSelected != b {
		t.Fatalf("live rule selection dropped: %q", c.ex.ruleSelected)
	}
	if got := c.ex.rulesTable.SelectedRows(); len(got) != 1 || got[0] != 0 {
		t.Fatalf("highlight did not follow the rule ID: %v, want [0]", got)
	}
	if _, err := c.proxy.Rules.Remove(b); err != nil {
		t.Fatal(err)
	}
	c.refreshExtras()
	if c.ex.ruleSelected != "" {
		t.Fatalf("stale rule selection: %q", c.ex.ruleSelected)
	}
	if got := c.ex.rulesTable.SelectedRows(); len(got) != 0 {
		t.Fatalf("stale highlight: %v", got)
	}
}

// Rebuilding an unchanged rule set must not repaint the table's selection.
func TestRuleSelectionRefreshIsIdempotent(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.setView("rules")
	id := addTestRule(t, c, "alpha")
	c.refreshExtras()
	c.ex.ruleSelected = id
	c.refreshExtras()
	before := c.ex.rulesTable.SelectedRows()
	for i := 0; i < 10; i++ {
		c.refreshExtras()
	}
	after := c.ex.rulesTable.SelectedRows()
	if len(before) != 1 || len(after) != 1 || before[0] != after[0] {
		t.Fatalf("selection changed on idle refresh: %v -> %v", before, after)
	}
}
