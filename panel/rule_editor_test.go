package panel

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/layout"
	localcapture "proxyware/capture"
)

func editorRuleJSON(t *testing.T, r localcapture.Rule) string {
	t.Helper()
	b, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// The editor widgets must be attached and absolute-positioned, otherwise a
// click handler alone would pass while the real frame shows nothing.
func TestRuleEditorWidgetsAreMounted(t *testing.T) {
	c := newKernelController(t)
	for _, item := range []struct {
		name string
		id   core.ElementID
	}{
		{"ruleEdit", c.ex.ruleEdit.ElementID()},
		{"ruleNew", c.ex.ruleNew.ElementID()},
		{"ruleEditor", c.ex.ruleEditor.ElementID()},
		{"ruleSave", c.ex.ruleSave.ElementID()},
		{"ruleCancel", c.ex.ruleCancel.ElementID()},
	} {
		if c.tree.Get(item.id) == nil {
			t.Errorf("%s is not attached to the tree", item.name)
		}
	}
	for _, w := range []interface{ Style() layout.Style }{
		c.ex.ruleEdit, c.ex.ruleNew, c.ex.ruleEditor, c.ex.ruleSave, c.ex.ruleCancel,
	} {
		if w.Style().Position != layout.PositionAbsolute {
			t.Error("rule editor widget is not absolutely positioned")
		}
	}
}

// Creating a rule from the template must go through the same persisted
// RuleSet the proxy reads, and the table must reflect it immediately.
func TestRuleEditorCreatesRuleFromTemplate(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Rules.SetPath(t.TempDir() + "/rules.json"); err != nil {
		t.Fatal(err)
	}
	c.setView("rules")
	drainMessages(c)
	clickButton(t, c, c.ex.ruleNew.ElementID())
	if !c.ruleEditorOpen || c.ruleEditingID != "" {
		t.Fatal("new-rule editor did not open")
	}
	if got := c.ex.ruleEditor.Value(); got != ruleEditorTemplate {
		t.Fatalf("editor was not prefilled with the template: %q", got)
	}
	c.ex.ruleEditor.SetValue(editorRuleJSON(t, localcapture.Rule{
		Name: "新建屏蔽", Enabled: true, Kind: localcapture.RuleBlock,
		Match: localcapture.RuleMatch{Host: "ads.example.com"}, Status: 403,
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Rules.List()
	if len(rules) != 1 || rules[0].Name != "新建屏蔽" || rules[0].Kind != localcapture.RuleBlock ||
		rules[0].Match.Host != "ads.example.com" {
		t.Fatalf("rules = %+v", rules)
	}
	if c.ruleEditorOpen || c.ex.ruleSelected != rules[0].ID {
		t.Errorf("editor state after save: open=%v selected=%q", c.ruleEditorOpen, c.ex.ruleSelected)
	}
	if got := c.ex.rulesTable.RowCount(); got != 1 {
		t.Errorf("rules table shows %d rows, want 1", got)
	}
	reloaded := localcapture.NewRuleSet()
	if err := reloaded.SetPath(c.proxy.Rules.Path()); err != nil {
		t.Fatal(err)
	}
	if got := reloaded.List(); len(got) != 1 || got[0].Name != "新建屏蔽" {
		t.Errorf("persisted rules = %+v", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已保存") {
		t.Errorf("message = %q", msg)
	}
}

// Editing must replace the clicked row, never insert a second rule, even if
// the pasted document carries a different id.
func TestRuleEditorEditsExistingRuleInPlace(t *testing.T) {
	c := newKernelController(t)
	r, err := c.proxy.Rules.Upsert(localcapture.Rule{
		Name: "旧规则", Enabled: true, Kind: localcapture.RuleBlock,
		Match: localcapture.RuleMatch{Path: "/old"}, Status: 403,
	})
	if err != nil {
		t.Fatal(err)
	}
	c.setView("rules")
	c.refreshExtras()
	c.ex.ruleSelected = r.ID
	clickButton(t, c, c.ex.ruleEdit.ElementID())
	if !c.ruleEditorOpen || c.ruleEditingID != r.ID {
		t.Fatalf("editing state = %v / %q", c.ruleEditorOpen, c.ruleEditingID)
	}
	var doc localcapture.Rule
	if err := json.Unmarshal([]byte(c.ex.ruleEditor.Value()), &doc); err != nil {
		t.Fatalf("editor did not contain the selected rule as JSON: %v", err)
	}
	if doc.Name != "旧规则" || doc.ID != r.ID {
		t.Errorf("prefilled document = %+v", doc)
	}
	doc.ID = "rule-999"
	doc.Name = "改后规则"
	doc.Kind = localcapture.RuleRewrite
	doc.SetHeaders = map[string]string{"X-Debug": "1"}
	c.ex.ruleEditor.SetValue(editorRuleJSON(t, doc))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	rules := c.proxy.Rules.List()
	if len(rules) != 1 {
		t.Fatalf("editing inserted/removed rules: %+v", rules)
	}
	if rules[0].ID != r.ID || rules[0].Name != "改后规则" ||
		rules[0].Kind != localcapture.RuleRewrite || rules[0].SetHeaders["X-Debug"] != "1" {
		t.Errorf("edited rule = %+v", rules[0])
	}
}

func TestRuleEditorRejectsInvalidDocument(t *testing.T) {
	c := newKernelController(t)
	c.setView("rules")
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.ex.ruleEditor.SetValue(`{"name":"broken","kind":"not-a-kind"}`)
	drainMessages(c)
	clickButton(t, c, c.ex.ruleSave.ElementID())
	if got := c.proxy.Rules.List(); len(got) != 0 {
		t.Errorf("invalid rule was stored: %+v", got)
	}
	if !c.ruleEditorOpen {
		t.Error("invalid JSON closed the editor and lost the user's input")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "规则无效") {
		t.Errorf("message = %q", msg)
	}
	// A malformed JSON document takes the other error path.
	c.ex.ruleEditor.SetValue(`{ not json`)
	clickButton(t, c, c.ex.ruleSave.ElementID())
	if !c.ruleEditorOpen || len(c.proxy.Rules.List()) != 0 {
		t.Error("malformed JSON was accepted")
	}
}

func TestRuleEditorCancelAndViewSwitchCloseIt(t *testing.T) {
	c := newKernelController(t)
	c.setView("rules")
	clickButton(t, c, c.ex.ruleNew.ElementID())
	clickButton(t, c, c.ex.ruleCancel.ElementID())
	if c.ruleEditorOpen || c.ruleEditingID != "" {
		t.Error("cancel did not close the editor")
	}
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.setView("text")
	if c.ruleEditorOpen || c.ruleEditingID != "" {
		t.Error("leaving the rules view left the editor open")
	}
}

// All four rule kinds must be expressible in the editor, not just block.
func TestRuleEditorAcceptsAllRuleKinds(t *testing.T) {
	c := newKernelController(t)
	c.setView("rules")
	docs := []localcapture.Rule{
		{Name: "block", Enabled: true, Kind: localcapture.RuleBlock, Match: localcapture.RuleMatch{Path: "/a"}, Status: 403},
		{Name: "rewrite", Enabled: true, Kind: localcapture.RuleRewrite, SetHeaders: map[string]string{"X-A": "1"}},
		{Name: "local", Enabled: true, Kind: localcapture.RuleMapLocal, Body: "mocked", Status: 200},
		{Name: "remote", Enabled: true, Kind: localcapture.RuleMapRemote, TargetHost: "127.0.0.1:9"},
	}
	for _, doc := range docs {
		clickButton(t, c, c.ex.ruleNew.ElementID())
		c.ex.ruleEditor.SetValue(editorRuleJSON(t, doc))
		clickButton(t, c, c.ex.ruleSave.ElementID())
	}
	rules := c.proxy.Rules.List()
	if len(rules) != len(docs) {
		t.Fatalf("rules = %+v, want %d", rules, len(docs))
	}
	for i, want := range docs {
		if rules[i].Kind != want.Kind || rules[i].Name != want.Name {
			t.Errorf("rule %d = %+v, want kind %q", i, rules[i], want.Kind)
		}
	}
}

// A rule created in the editor must affect real traffic, not just the table.
func TestRuleEditorCreatedRewriteReachesOrigin(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.Start(); err != nil {
		t.Fatal(err)
	}
	defer c.proxy.Stop()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Header.Get("X-Rule-Editor"))
	}))
	defer origin.Close()
	c.setView("rules")
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.ex.ruleEditor.SetValue(editorRuleJSON(t, localcapture.Rule{
		Name: "注入头", Enabled: true, Kind: localcapture.RuleRewrite,
		SetHeaders: map[string]string{"X-Rule-Editor": "from-editor"},
	}))
	clickButton(t, c, c.ex.ruleSave.ElementID())
	proxyURL, _ := url.Parse("http://" + c.proxy.ListenAddr())
	resp, err := (&http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}).Get(origin.URL + "/check")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != 200 || string(body) != "from-editor" {
		t.Errorf("origin saw %d %q, want the editor-created rewrite", resp.StatusCode, body)
	}
}
