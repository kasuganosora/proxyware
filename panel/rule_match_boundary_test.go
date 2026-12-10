package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The JSON editor is the GUI surface for rule conditions; the template must
// advertise them and a save/load round trip must keep every one of them.
func TestRuleEditorRoundTripsMatchConditions(t *testing.T) {
	for _, key := range []string{"headers", "body", "regex", "negate"} {
		if !strings.Contains(ruleEditorTemplate, `"match"`) || !strings.Contains(ruleEditorTemplate, key) {
			t.Errorf("new-rule template does not advertise %q: %s", key, ruleEditorTemplate)
		}
	}
	c := newKernelController(t)
	if err := c.proxy.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	c.setView("rules")
	drainMessages(c)
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.ex.ruleEditor.SetValue(editorRuleJSON(t, localcapture.Rule{
		Name: "条件屏蔽", Enabled: true, Kind: localcapture.RuleBlock,
		Match: localcapture.RuleMatch{
			Path: `^/v\d/`, Regex: true,
			Headers: map[string]string{"X-Client": "^ios"},
			Body:    "secret", Negate: true,
		},
		Status: 403,
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Rules.List()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v", rules)
	}
	m := rules[0].Match
	if !m.Regex || !m.Negate || m.Path != `^/v\d/` ||
		m.Headers["X-Client"] != "^ios" || m.Body != "secret" {
		t.Errorf("conditions lost in the editor: %+v", m)
	}
	if err := rules[0].Validate(); err != nil {
		t.Errorf("saved condition fails validation: %v", err)
	}
	reloaded := localcapture.NewRuleSet()
	if err := reloaded.SetPath(c.proxy.Rules.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || !got[0].Match.Regex ||
		got[0].Match.Headers["X-Client"] != "^ios" {
		t.Errorf("persisted conditions = %+v", got)
	}
}

// Invalid regex must be surfaced by the editor instead of installing a rule
// that looks enabled but can never fire.
func TestRuleEditorRejectsInvalidMatchRegex(t *testing.T) {
	c := newKernelController(t)
	c.setView("rules")
	drainMessages(c)
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.ex.ruleEditor.SetValue(`{"name":"broken","enabled":true,"kind":"block",` +
		`"match":{"host":"[","regex":true},"status":403}`)
	clickButton(t, c, c.ex.ruleSave.ElementID())
	if len(c.proxy.Rules.List()) != 0 {
		t.Fatal("invalid regex rule was installed")
	}
	if !c.ruleEditorOpen {
		t.Error("editor closed on a rejected rule")
	}
	if !strings.Contains(lastMessage(c), "正则") {
		t.Errorf("error message did not explain the regex: %q", lastMessage(c))
	}
}
