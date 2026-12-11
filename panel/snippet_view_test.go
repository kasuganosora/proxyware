package panel

import (
	"strings"
	"testing"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	localcapture "proxyware/capture"
)

func codeViewController(t *testing.T) *Controller {
	t.Helper()
	c, store, _ := kernelSettingsController(t)
	store.Add(&localcapture.Record{
		Method: "POST", URL: "http://code.example.com/v1/items",
		Host: "code.example.com", Path: "/v1/items", Status: "200",
		ReqHeaders: []localcapture.Header{{Key: "Content-Type", Value: "application/json"}},
		ReqRaw:     []byte(`{"ok":true}`),
	})
	c.refresh()
	selected := -1
	for i := range c.records {
		if c.records[i].Host == "code.example.com" {
			selected = i
		}
	}
	if selected < 0 {
		t.Fatal("fixture record missing")
	}
	c.selectRecordIndex(selected)
	c.setView("code")
	return c
}

// The code view must use the kernel generator for every language, and the
// clipboard action must copy exactly what is displayed.
func TestCodeViewCyclesLanguagesAndCopies(t *testing.T) {
	c := codeViewController(t)
	if got := c.ex.codeEditor.Value(); !strings.Contains(got, "curl -X 'POST'") {
		t.Fatalf("initial cURL snippet = %q", got)
	}
	seen := map[localcapture.SnippetKind]bool{}
	for i := 0; i < len(localcapture.SnippetKinds); i++ {
		code := c.ex.codeEditor.Value()
		if !strings.Contains(code, "code.example.com/v1/items") {
			t.Fatalf("%s snippet lost the URL: %s", c.ex.codeLang, code)
		}
		if got := c.ex.codeLangBtn.Content(); got != "语言："+c.ex.codeLang.Label() {
			t.Fatalf("language button = %q, lang=%s", got, c.ex.codeLang)
		}
		if got := c.ex.codeInfo.Text(); !strings.Contains(got, c.ex.codeLang.Label()) {
			t.Fatalf("info line = %q, lang=%s", got, c.ex.codeLang)
		}
		seen[c.ex.codeLang] = true
		clickButton(t, c, c.ex.codeLangBtn.ElementID())
	}
	if len(seen) != len(localcapture.SnippetKinds) {
		t.Fatalf("language cycle covered %d/%d targets", len(seen), len(localcapture.SnippetKinds))
	}
	if c.ex.codeLang != localcapture.SnippetCurl {
		t.Fatalf("cycle did not wrap: %s", c.ex.codeLang)
	}
	drainMessages(c)
	clickButton(t, c, c.ex.copyCodeBtn.ElementID())
	// No clipboard platform in the harness: copyText reports a shortened
	// preview of the generated code through the message channel.
	if msg := lastMessage(c); !strings.Contains(msg, "curl") {
		t.Fatalf("copy did not use the displayed snippet: %q", msg)
	}
}

func TestCodeViewHandlesTunnelAndNoSelection(t *testing.T) {
	c := codeViewController(t)
	// A CONNECT tunnel cannot be expressed as a request snippet.
	c.records[c.selected].Tunnel = true
	c.refreshCodeView()
	if c.ex.codeEditor.Value() != "" ||
		!strings.Contains(c.ex.codeInfo.Text(), "CONNECT") {
		t.Fatalf("tunnel produced code instead of an explanation: %q / %q",
			c.ex.codeEditor.Value(), c.ex.codeInfo.Text())
	}
	c.selected = -1
	c.refreshCodeView()
	if !strings.Contains(c.ex.codeInfo.Text(), "请先选中一条会话") {
		t.Fatalf("no-selection info = %q", c.ex.codeInfo.Text())
	}
}

// Nine tab headers must still fit, and every code-view control must be
// hittable in a real Metal frame.
func TestCodeViewRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/v1/items",
		Host: "api.example.com", Path: "/v1/items", Status: "200",
		RespBody: "ok",
	})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	env.tree.SetLayout(env.tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("code")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	var tabsWidth float32
	for _, tab := range c.ex.viewTabs.List() {
		tabsWidth += env.cfg.TextRenderer.MeasureText(tab.Label, c.ex.viewTabs.FontSize()) + c.ex.viewTabs.TabPadding()*2
	}
	if b := env.tree.Get(c.ex.viewTabs.ElementID()).Layout().Bounds; tabsWidth > b.Width {
		t.Fatalf("%d tabs need %.0fpx, only %.0fpx available", len(c.ex.viewTabs.List()), tabsWidth, b.Width)
	}
	for name, id := range map[string]core.ElementID{
		"language": c.ex.codeLangBtn.ElementID(), "copy": c.ex.copyCodeBtn.ElementID(),
		"editor": c.ex.codeEditor.ElementID(), "info": c.ex.codeInfo.ElementID(),
	} {
		b := env.tree.Get(id).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s has empty real-frame bounds: %+v", name, b)
		}
		if name == "language" || name == "copy" {
			if hit := env.tree.HitTest(b.X+b.Width/2, b.Y+b.Height/2); hit != id {
				t.Errorf("%s not hittable: %v", name, hit)
			}
		}
	}
	env.renderFrames(root, 2)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_code_view.png"); err != nil {
		t.Fatal(err)
	}
}
