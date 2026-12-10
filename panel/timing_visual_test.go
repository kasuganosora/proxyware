package panel

import (
	"strings"
	"testing"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	localcapture "proxyware/capture"
)

// A real Metal frame must show the Timeline in the text inspector without
// pushing the structured panel or the toolbar out of place.
func TestTimelineRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	store.Add(&localcapture.Record{
		Method: "GET", URL: "http://api.example.com/v1/items",
		Host: "api.example.com", Path: "/v1/items", Status: "200",
		Reason: "OK", RespBody: `{"ok":true}`,
		Timing: &localcapture.Timing{
			DNS: 1.2, Connect: 3.4, TLS: 5.6,
			Send: 0.7, Wait: 8.9, Receive: 2.3,
		},
	})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	env.tree.SetLayout(env.tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("text")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	text := c.textView.Text()
	if !strings.Contains(text, "── 时序 (ms) ──") || !strings.Contains(text, "首字节 19.8") {
		t.Fatalf("Timeline missing from the rendered inspector: %q", shorten(text, 400))
	}
	if !strings.Contains(text, "\n\n── 时序") {
		t.Fatal("Timeline is glued to the body instead of starting a new section")
	}
	lines := strings.Split(text, "\n")
	section := -1
	for i, ln := range lines {
		if strings.Contains(ln, "── 时序 (ms) ──") {
			section = i
			break
		}
	}
	if section < 0 || c.jsonBodyEndLine > section {
		t.Fatalf("JSON highlight reaches into the Timeline: end=%d section=%d",
			c.jsonBodyEndLine, section)
	}
	if !c.jsonHighlight || c.jsonBodyEndLine != section-1 {
		t.Fatalf("JSON body itself is no longer highlighted: on=%v end=%d body=%d",
			c.jsonHighlight, c.jsonBodyEndLine, c.jsonBodyLine)
	}
	if spans := c.highlightLine(c.jsonBodyLine, lines[c.jsonBodyLine]); spans == nil {
		t.Error("JSON body line lost its syntax colours")
	}
	if spans := c.highlightLine(section, lines[section]); spans != nil {
		t.Errorf("Timeline section header was JSON-highlighted: %+v", spans)
	}
	for name, w := range map[string]interface{ ElementID() core.ElementID }{
		"text": c.textView, "meta": c.metaText, "metrics": c.metricsText,
	} {
		b := env.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s has empty real-frame bounds: %+v", name, b)
		}
	}
	env.renderFrames(root, 2)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_timeline.png"); err != nil {
		t.Fatal(err)
	}
}
