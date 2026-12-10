package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The paused view's JSON array editor is the only surface for breakpoint
// conditions, so its template and save path must carry the new fields.
func TestBreakEditorRoundTripsConditions(t *testing.T) {
	for _, key := range []string{"headers", "body", "regex", "negate"} {
		if !strings.Contains(breakEditorTemplate, key) {
			t.Errorf("breakpoint template does not advertise %q: %s", key, breakEditorTemplate)
		}
	}
	c := newKernelController(t)
	if err := c.proxy.Breakpoints.SetPath(t.TempDir() + "/breakpoints.json"); err != nil {
		t.Fatal(err)
	}
	openBreakEditorFor(t, c)
	c.ex.ruleEditor.SetValue(breakDocsJSON(t, []localcapture.BreakpointRule{{
		Name: "条件断点", Enabled: true, Phase: localcapture.BreakResponse,
		Path: `^/v\d/`, Regex: true,
		Headers: map[string]string{"X-Client": "^ios"},
		Body:    "secret", Negate: true,
	}}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Breakpoints.List()
	if len(rules) != 1 {
		t.Fatalf("rules = %+v", rules)
	}
	r := rules[0]
	if !r.Regex || !r.Negate || r.Body != "secret" ||
		r.Headers["X-Client"] != "^ios" || r.Path != `^/v\d/` {
		t.Errorf("conditions lost in the editor: %+v", r)
	}
	reloaded := localcapture.NewBreakpointManager()
	if err := reloaded.SetPath(c.proxy.Breakpoints.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || !got[0].Regex ||
		got[0].Headers["X-Client"] != "^ios" {
		t.Errorf("persisted conditions = %+v", got)
	}
}

func TestBreakEditorRejectsInvalidConditionRegex(t *testing.T) {
	c := newKernelController(t)
	openBreakEditorFor(t, c)
	c.ex.ruleEditor.SetValue(`[{"name":"broken","enabled":true,"phase":"request","path":"[","regex":true}]`)
	clickButton(t, c, c.ex.ruleSave.ElementID())
	if len(c.proxy.Breakpoints.List()) != 0 {
		t.Fatal("invalid condition regex was installed")
	}
	if !strings.Contains(lastMessage(c), "正则") {
		t.Errorf("error message did not explain the regex: %q", lastMessage(c))
	}
}
