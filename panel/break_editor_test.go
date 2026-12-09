package panel

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	localcapture "proxyware/capture"
)

func breakDocsJSON(t *testing.T, rules []localcapture.BreakpointRule) string {
	t.Helper()
	b, err := json.MarshalIndent(rules, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func openBreakEditorFor(t *testing.T, c *Controller) {
	t.Helper()
	c.setView("paused")
	drainMessages(c)
	clickButton(t, c, c.ex.breakRulesBtn.ElementID())
	if !c.breakEditorOpen || c.ruleEditorOpen {
		t.Fatal("breakpoint editor did not open in its own mode")
	}
}

func TestBreakEditorOpensWithLiveRuleList(t *testing.T) {
	c := newKernelController(t)
	for _, r := range []localcapture.BreakpointRule{
		{Name: "暂停写请求", Enabled: true, Phase: localcapture.BreakRequest, Path: "/api"},
		{Name: "暂停响应", Enabled: false, Phase: localcapture.BreakResponse, Host: "api.example.com"},
	} {
		if _, err := c.proxy.Breakpoints.Upsert(r); err != nil {
			t.Fatal(err)
		}
	}
	openBreakEditorFor(t, c)
	var got []localcapture.BreakpointRule
	if err := json.Unmarshal([]byte(c.ex.ruleEditor.Value()), &got); err != nil {
		t.Fatalf("editor content is not a rule array: %v", err)
	}
	if len(got) != 2 || got[0].Name != "暂停写请求" || got[0].ID == "" ||
		got[1].Phase != localcapture.BreakResponse {
		t.Fatalf("editor content = %+v", got)
	}
	if got := c.ex.ruleEditorInfo.Text(); got != breakEditorHint {
		t.Errorf("editor hint = %q, want %q", got, breakEditorHint)
	}
}

// One save must apply add + edit + remove as a diff against the live list,
// preserving the IDs of rules that stayed in the document.
func TestBreakEditorSyncsAddEditAndRemove(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Breakpoints.SetPath(t.TempDir() + "/breakpoints.json"); err != nil {
		t.Fatal(err)
	}
	kept, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "保留", Enabled: true, Phase: localcapture.BreakRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "待删除", Enabled: true, Phase: localcapture.BreakBoth,
	}); err != nil {
		t.Fatal(err)
	}
	openBreakEditorFor(t, c)
	c.ex.ruleEditor.SetValue(breakDocsJSON(t, []localcapture.BreakpointRule{
		{ID: kept.ID, Name: "改后", Enabled: false, Phase: localcapture.BreakResponse, Host: "api.example.com"},
		{Name: "新增", Enabled: true, Phase: localcapture.BreakRequest, Path: "/new"},
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Breakpoints.List()
	if len(rules) != 2 {
		t.Fatalf("rules = %+v, want 2", rules)
	}
	if rules[0].ID != kept.ID || rules[0].Name != "改后" || rules[0].Enabled ||
		rules[0].Phase != localcapture.BreakResponse || rules[0].Host != "api.example.com" {
		t.Errorf("edited rule = %+v", rules[0])
	}
	if rules[1].ID == "" || rules[1].Name != "新增" || rules[1].Path != "/new" {
		t.Errorf("new rule = %+v", rules[1])
	}
	if c.breakEditorOpen {
		t.Error("editor stayed open after a successful save")
	}
	reloaded := localcapture.NewBreakpointManager()
	if err := reloaded.SetPath(c.proxy.Breakpoints.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 2 || got[0].Name != "改后" {
		t.Errorf("persisted breakpoints = %+v", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已保存") {
		t.Errorf("message = %q", msg)
	}
}

func TestBreakEditorRejectsInvalidDocuments(t *testing.T) {
	c := newKernelController(t)
	orig, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "原有", Enabled: true, Phase: localcapture.BreakRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	openBreakEditorFor(t, c)
	for _, doc := range []string{
		`null`,
		`[{ "name": "bad", "phase": "sometimes" }]`,
		`[{ "id": "bp-1", "phase": "request" }, { "id": "bp-1", "phase": "response" }]`,
		`{ not an array`,
	} {
		c.ex.ruleEditor.SetValue(doc)
		drainMessages(c)
		clickButton(t, c, c.ex.ruleSave.ElementID())
		if !c.breakEditorOpen {
			t.Fatalf("document %q closed the editor", doc)
		}
		if got := c.proxy.Breakpoints.List(); len(got) != 1 || got[0].ID != orig.ID {
			t.Fatalf("document %q changed the live rules: %+v", doc, got)
		}
		if msg := lastMessage(c); !strings.Contains(msg, "断点规则无效") {
			t.Errorf("document %q produced message %q", doc, msg)
		}
	}
}

func TestBreakEditorEmptyArrayClearsRules(t *testing.T) {
	c := newKernelController(t)
	if _, err := c.proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
		Name: "待清", Enabled: true, Phase: localcapture.BreakRequest,
	}); err != nil {
		t.Fatal(err)
	}
	openBreakEditorFor(t, c)
	c.ex.ruleEditor.SetValue(`[]`)
	clickButton(t, c, c.ex.ruleSave.ElementID())
	if got := c.proxy.Breakpoints.List(); len(got) != 0 {
		t.Errorf("rules were not cleared: %+v", got)
	}
}

// A rule created in the editor must actually pause real traffic; otherwise
// the document would only be a pretty list in the UI.
func TestBreakEditorCreatedRulePausesRealRequest(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	c.proxy.Breakpoints.SetTimeout(5 * time.Second)
	openBreakEditorFor(t, c)
	c.ex.ruleEditor.SetValue(breakDocsJSON(t, []localcapture.BreakpointRule{
		{Name: "暂停全部", Enabled: true, Phase: localcapture.BreakRequest},
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	proxyURL, _ := url.Parse("http://" + c.proxy.ListenAddr())
	client := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}, Timeout: 8 * time.Second}
	done := make(chan struct{})
	go func() {
		defer close(done)
		resp, err := client.Get("http://127.0.0.1:1/paused")
		if err == nil {
			_ = resp.Body.Close()
		}
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) && c.proxy.Breakpoints.PendingCount() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	if c.proxy.Breakpoints.PendingCount() != 1 {
		t.Fatal("editor-created breakpoint did not pause the request")
	}
	for _, p := range c.proxy.Breakpoints.PendingList() {
		c.proxy.Breakpoints.Resolve(p.ID, localcapture.BreakDrop, localcapture.BreakEdit{})
	}
	<-done
}

func TestBreakEditorCancelAndViewSwitch(t *testing.T) {
	c := newKernelController(t)
	openBreakEditorFor(t, c)
	clickButton(t, c, c.ex.ruleCancel.ElementID())
	if c.breakEditorOpen {
		t.Error("cancel did not close the breakpoint editor")
	}
	openBreakEditorFor(t, c)
	c.setView("rules")
	if c.breakEditorOpen {
		t.Error("leaving the paused view left the breakpoint editor open")
	}
}

// After a restart the editor's "add a rule" operation must append, not
// silently replace the first loaded breakpoint (Upsert allocates from nextID).
func TestBreakEditorAddAfterReloadKeepsExistingRules(t *testing.T) {
	path := t.TempDir() + "/breakpoints.json"
	seed := localcapture.NewBreakpointManager()
	if err := seed.SetPath(path); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"原有 A", "原有 B"} {
		if _, err := seed.Upsert(localcapture.BreakpointRule{
			Name: name, Enabled: true, Phase: localcapture.BreakRequest,
		}); err != nil {
			t.Fatal(err)
		}
	}
	c := newKernelController(t)
	if err := c.proxy.Breakpoints.SetPath(path); err != nil {
		t.Fatal(err)
	}
	openBreakEditorFor(t, c)
	var doc []localcapture.BreakpointRule
	if err := json.Unmarshal([]byte(c.ex.ruleEditor.Value()), &doc); err != nil {
		t.Fatal(err)
	}
	doc = append(doc, localcapture.BreakpointRule{
		Name: "新增", Enabled: true, Phase: localcapture.BreakResponse,
	})
	c.ex.ruleEditor.SetValue(breakDocsJSON(t, doc))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	got := c.proxy.Breakpoints.List()
	if len(got) != 3 {
		t.Fatalf("rules = %+v, want 3", got)
	}
	seen := map[string]bool{}
	for i, r := range got {
		if seen[r.ID] {
			t.Errorf("duplicate ID %q", r.ID)
		}
		seen[r.ID] = true
		if i < 2 && r.Name != ([]string{"原有 A", "原有 B"})[i] {
			t.Errorf("rule %d was overwritten: %+v", i, r)
		}
	}
	if got[2].Name != "新增" {
		t.Errorf("new rule = %+v", got[2])
	}
}
