package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The scripting/mock editor is the GUI's only path into ScriptManager and
// MockSet. Its button lives in the code view, next to the snippet actions,
// and switching view must land on the stats view that owns the JSON editor.
func TestScriptingEditorRoundTripsScriptsAndMocks(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.setView("code")
	clickButton(t, c, c.ex.scriptingBtn.ElementID())
	if c.view != "stats" || c.kernelEditorMode != "scripting" {
		t.Fatalf("view=%q editor=%q", c.view, c.kernelEditorMode)
	}
	if got := c.ex.kernelEditor.Value(); !strings.Contains(got, `"scripts"`) ||
		!strings.Contains(got, `"mocks"`) {
		t.Fatalf("editor did not open the scripting document: %q", got)
	}
	c.ex.kernelEditor.SetValue(`{
		"scripts": [{"name":"from-gui","enabled":true,
			"source":"function onRequest(ctx){ctx.setHeader('X-Gui','1');}"}],
		"mocks": [{"name":"gui-mock","enabled":true,"status":201,"body":"ok",
			"match":{"path":"/gui"}}]
	}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if len(c.proxy.Scripts.List()) != 1 || len(c.proxy.Mocks.List()) != 1 {
		t.Fatalf("kernel lists = %d scripts / %d mocks",
			len(c.proxy.Scripts.List()), len(c.proxy.Mocks.List()))
	}
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	// A syntax error in one script must reject the whole document: neither
	// list may be half-installed.
	clickButton(t, c, c.ex.scriptingBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"scripts":[{"name":"bad","source":"function onRequest(ctx) {"}],"mocks":[]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "scripting" {
		t.Fatal("invalid scripting document closed the editor")
	}
	if len(c.proxy.Scripts.List()) != 1 || len(c.proxy.Mocks.List()) != 1 {
		t.Fatal("invalid scripting document mutated the kernel lists")
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
}

func TestPostmanButtonExportsCollection(t *testing.T) {
	c, _, dir := kernelSettingsController(t)
	path := filepath.Join(dir, "api.postman_collection.json")
	c.SetPostmanFile(path)
	if got := c.PostmanFile(); got != path {
		t.Fatalf("postman file = %q", got)
	}
	c.setView("code")
	clickButton(t, c, c.ex.postmanBtn.ElementID())
	data := waitForFile(t, path)
	if !strings.Contains(data, postmanSchemaField()) {
		t.Fatalf("exported file is not a Postman v2.1 collection: %s", data)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatal(err)
	}
	// The kernel owns aggregation, so a second export of the same snapshot
	// must be byte-identical apart from nothing at all.
	first := data
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	clickButton(t, c, c.ex.postmanBtn.ElementID())
	if second := waitForFile(t, path); second != first {
		t.Error("GUI export is not reproducible for the same session snapshot")
	}
}

func postmanSchemaField() string {
	return `"schema": "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"`
}
