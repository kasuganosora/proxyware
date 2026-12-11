package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// "网络工具" is the GUI path to SetTools/NoCaching/BlockCookies. It shares
// the JSON kernel editor with the MITM scope and annotation surfaces.
func TestToolsEditorRoundTripsKernel(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	clickButton(t, c, c.ex.toolsBtn.ElementID())
	if c.kernelEditorMode != "tools" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.ex.kernelEditor.Value(); !strings.Contains(got, `"no_caching": false`) {
		t.Fatalf("editor did not load the live tool state: %q", got)
	}
	if got := c.kernelEditorHint(); got != toolsHint {
		t.Errorf("editor hint = %q", got)
	}
	c.ex.kernelEditor.SetValue(`{"no_caching":true,"block_cookies":true}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if !c.proxy.NoCaching() || !c.proxy.BlockCookies() {
		t.Fatalf("kernel tools = %v", c.proxy.Tools())
	}
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	// Reopen shows the live state, and bad JSON must not clear it.
	clickButton(t, c, c.ex.toolsBtn.ElementID())
	if got := c.ex.kernelEditor.Value(); !strings.Contains(got, `"no_caching": true`) {
		t.Fatalf("editor did not reload the live state: %q", got)
	}
	c.ex.kernelEditor.SetValue(`{"no_caching":`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "tools" || !c.proxy.NoCaching() || !c.proxy.BlockCookies() {
		t.Fatal("invalid JSON changed the kernel tools")
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
	// Turning both off is a valid save, not a no-op.
	clickButton(t, c, c.ex.toolsBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"no_caching":false,"block_cookies":false}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if len(c.proxy.Tools()) != 0 {
		t.Fatalf("tools stayed on: %v", c.proxy.Tools())
	}
}

func TestToolsButtonLayoutAndStateSync(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	m := c.frame.metrics(1280, 800)
	b := c.tree.Get(c.ex.toolsBtn.ElementID()).Layout().Bounds
	if b.Width <= 0 || b.Height <= 0 || b.Y+b.Height > m.formY+m.formH+1 ||
		b.X+b.Width > m.formX+m.formW+1 {
		t.Fatalf("tools button escapes the stats view: %+v", b)
	}
	for _, o := range []widget.Widget{c.ex.flushSaveBtn, c.ex.caPEMBtn, c.ex.kernelStateText2} {
		ob := c.tree.Get(o.ElementID()).Layout().Bounds
		if b.X < ob.X+ob.Width && b.X+b.Width > ob.X &&
			b.Y < ob.Y+ob.Height && b.Y+b.Height > ob.Y {
			t.Errorf("tools button overlaps a stats control: %+v vs %+v", b, ob)
		}
	}
	// An out-of-band (CLI or test) change must reach the state text.
	c.Layout(c.tree, nil, 1280, 800)
	c.proxy.SetTools(true, true)
	c.Layout(c.tree, nil, 1280, 800)
	if got := c.ex.kernelStateText2.Text(); !strings.Contains(got, "无缓存/Cookie") {
		t.Errorf("kernel state text stale: %q", got)
	}
	if c.lastKernelState != c.kernelStateSignature() {
		t.Error("tools are not part of the kernel state signature")
	}
}

func TestDiagnosticsShowNetworkTools(t *testing.T) {
	r := &localcapture.Record{
		Method: "GET", Host: "api.example.com", Status: "200",
		Tools: []string{localcapture.ToolNoCaching, localcapture.ToolBlockCookies},
	}
	got := kernelDiagnostics(r, false)
	if !strings.Contains(got, "── 网络工具 ──") ||
		!strings.Contains(got, localcapture.ToolNoCaching) ||
		!strings.Contains(got, localcapture.ToolBlockCookies) {
		t.Fatalf("diagnostics omitted tools: %q", got)
	}
	if !r.Matches("无缓存") {
		t.Error("a tool name is not searchable")
	}
}

// The kernel-state line carries MITM scope, throttle and tool names. A real
// 2x Metal frame showed the longer numeric throttle label truncated after
// "…", hiding the tool state entirely.
func TestKernelStateLineFitsInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	proxy.SetTools(true, true)
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if env.cfg.TextRenderer == nil {
		t.Skip("no text renderer in this environment")
	}
	b := env.tree.Get(c.ex.kernelStateText2.ElementID()).Layout().Bounds
	w := env.cfg.TextRenderer.MeasureText(c.ex.kernelStateText2.Text(), c.ex.kernelStateText2.FontSize())
	if w > b.Width {
		t.Errorf("kernel state line needs %.0fpt but has %.0fpt: %q", w, b.Width,
			c.ex.kernelStateText2.Text())
	}
	if !strings.Contains(c.ex.kernelStateText2.Text(), "工具 无缓存/Cookie") {
		t.Errorf("tool state missing: %q", c.ex.kernelStateText2.Text())
	}
}
