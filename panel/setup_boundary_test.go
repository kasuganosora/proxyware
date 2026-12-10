package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

func setupBoundaryController(t *testing.T) (*Controller, *clipboardPlatform) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	clip := &clipboardPlatform{}
	cfg.Platform = clip
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	c, _ := newController(t, tree, cfg, store, proxy)
	return c, clip
}

// The kernel exposes PACConfig and the CA install guide, but startup only
// printed them to stdout. A GUI launched without a terminal had no way to
// reach the PAC URL or verify the CA fingerprint.
func TestCopyProxySetupReachesKernelPACAndCAGuides(t *testing.T) {
	c, clip := setupBoundaryController(t)
	pac, err := localcapture.SystemProxyConfigFromAddr("127.0.0.1:8888")
	if err != nil {
		t.Fatal(err)
	}
	c.proxy.EnablePAC(pac)
	clickMenuItem(t, c, "复制代理 / CA 信息")
	got := clip.clipboard
	for _, want := range []string{"127.0.0.1:8888", pac.PACURL, "系统代理", "HTTPS 解密未启用"} {
		if !strings.Contains(got, want) {
			t.Fatalf("setup text is missing %q: %q", want, shorten(got, 300))
		}
	}
	if strings.Contains(got, "SHA-256") {
		t.Fatal("CA guide leaked into a session with MITM disabled")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已复制") {
		t.Fatalf("feedback = %q", msg)
	}
}

func TestCopyProxySetupIncludesTrustedCAFingerprint(t *testing.T) {
	c, clip := setupBoundaryController(t)
	dir := t.TempDir()
	if err := c.proxy.EnableMITM(dir); err != nil {
		t.Fatal(err)
	}
	ca := c.proxy.CA()
	if ca == nil {
		t.Fatal("MITM enabled but CA() is nil")
	}
	clickMenuItem(t, c, "复制代理 / CA 信息")
	got := clip.clipboard
	for _, want := range []string{"SHA-256", ca.Fingerprint(), ca.CAPath(), "本地 CA 证书"} {
		if !strings.Contains(got, want) {
			t.Fatalf("setup text is missing %q: %q", want, shorten(got, 400))
		}
	}
}

// One more menu entry must not push the already-clamped popup over the
// status bar. clampMenuPosition has a bottom inset for exactly this reason.
func TestSetupMenuItemKeepsPopupInsideWindow(t *testing.T) {
	c, tree, root, _ := menuLayoutEnv(t)
	tree.SetLayout(tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.Layout(tree, root, 1280, 800)
	c.buildContextMenu()
	rect := c.ex.ctxMenu.MenuRect()
	x, y := c.clampMenuPosition(300, 240)
	if y < 8 || y+rect.Height > 800-statusH-8 {
		t.Fatalf("popup does not fit: y=%v height=%v bottom=%v", y, rect.Height, y+rect.Height)
	}
	c.ex.ctxMenu.Show(x, y)
	// The last item (a column toggle) must still be hittable after clamping.
	// Dividers are 9px rather than a full item, so the offset has to be summed.
	items := c.ex.ctxMenu.Items()
	idx := len(items) - 1
	iy := y + c.cfg.SpaceXS
	for _, it := range items[:idx] {
		if it.Divider {
			iy += 9
		} else {
			iy += c.ex.ctxMenu.ItemHeight()
		}
	}
	iy += c.ex.ctxMenu.ItemHeight() / 2
	ix := x + 20
	if hit := tree.HitTest(ix, iy); hit != c.ex.ctxMenu.ElementID() {
		t.Fatalf("last menu item not hittable after adding the setup entry: %v", hit)
	}
}

// ClientAddr (which client used the shared proxy port) and ReplayOf (which
// session a replay came from) were kernel fields with no GUI surface at all.
func TestKernelProvenanceReachesTextInspector(t *testing.T) {
	c, _ := setupBoundaryController(t)
	c.store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Path: "/one", Status: "200",
		ClientAddr: "127.0.0.1:54321", ReplayOf: 7,
	})
	c.refresh()
	c.selectRecordIndex(0)
	got := c.textView.Text()
	for _, want := range []string{"── 会话来源 ──", "127.0.0.1:54321", "回放来源：回放 #7"} {
		if !strings.Contains(got, want) {
			t.Fatalf("inspector is missing %q: %q", want, shorten(got, 300))
		}
	}
}

func TestKernelProvenanceStaysHiddenWhenAbsent(t *testing.T) {
	c, _ := setupBoundaryController(t)
	c.store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Path: "/one", Status: "200",
	})
	c.refresh()
	c.selectRecordIndex(0)
	if strings.Contains(c.textView.Text(), "── 会话来源 ──") {
		t.Fatal("empty provenance should not add an empty section")
	}
}

// A replay typed from scratch (ReplayOf == 0) used to be indistinguishable
// from a captured session in the inspector.
func TestReplaySourceIsVisibleWithoutNoiseForPlainCaptures(t *testing.T) {
	c, _ := setupBoundaryController(t)
	c.store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Status: "200", Source: "replay",
	})
	c.refresh()
	c.selectRecordIndex(0)
	got := c.textView.Text()
	if !strings.Contains(got, "捕获来源：replay") {
		t.Fatalf("replay provenance missing: %q", shorten(got, 300))
	}
	if strings.Contains(got, "── 协议 ──") {
		t.Fatal("plain HTTP/1.1 replay should not add a protocol section")
	}
	c.store.Clear()
	c.store.Add(&localcapture.Record{
		Method: "GET", Host: "api.example.com", Status: "200", Source: "proxy",
	})
	c.refresh()
	c.selectRecordIndex(0)
	if strings.Contains(c.textView.Text(), "── 会话来源 ──") {
		t.Fatal("ordinary capture gained a noisy provenance section")
	}
}
