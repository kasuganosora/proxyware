package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The MITM scope editor is the GUI surface for wildcard patterns; its hint
// must show the syntax and its caption must fit the 2x DPI frame.
func TestMITMScopeEditorCarriesWildcards(t *testing.T) {
	if !strings.Contains(mitmHostsHint, "*.example.com") ||
		!strings.Contains(mitmHostsHint, "bank.*") {
		t.Fatalf("hint does not show wildcard syntax: %s", mitmHostsHint)
	}
	c := newKernelController(t)
	c.setView("stats")
	clickButton(t, c, c.ex.mitmHostsBtn.ElementID())
	if c.kernelEditorMode != "mitm-hosts" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.ex.kernelEditorInfo.Text(); !strings.Contains(got, "通配符") {
		t.Errorf("caption does not mention wildcards: %q", got)
	}
	if got := c.ex.kernelEditor.Placeholder(); got != mitmHostsHint {
		t.Errorf("placeholder = %q", got)
	}
	c.ex.kernelEditor.SetValue(`{"allow":["*.example.com"],"bypass":["bank.*"]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	allow, bypass := c.proxy.MITMHosts()
	if len(allow) != 1 || allow[0] != "*.example.com" ||
		len(bypass) != 1 || bypass[0] != "bank.*" {
		t.Fatalf("editor lost wildcards: %v / %v", allow, bypass)
	}
}

func TestMITMScopeCaptionFitsInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	c, root := newController(t, env.tree, env.cfg, store,
		localcapture.NewProxy("127.0.0.1:0", store))
	c.setView("stats")
	clickButton(t, c, c.ex.mitmHostsBtn.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	info := env.tree.Get(c.ex.kernelEditorInfo.ElementID()).Layout().Bounds
	if info.Width <= 0 {
		t.Fatalf("caption has no viewport: %+v", info)
	}
	if env.cfg.TextRenderer != nil {
		if want := env.cfg.TextRenderer.MeasureText(c.ex.kernelEditorInfo.Text(), c.ex.kernelEditorInfo.FontSize()); want > info.Width/2 {
			t.Errorf("caption needs %.0fpx but only %.0fpx is usable", want, info.Width/2)
		}
	}
}
