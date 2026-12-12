package panel

import (
	"net/http"
	"strings"
	"testing"
	"time"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
	localcapture "proxyware/capture"
)

// renderKernelFrame produces a real Metal frame for the kernel views. Layout
// assertions alone cannot catch a view whose widgets are stacked at zero
// bounds or whose text is clipped at 2x DPI, so these frames are inspected.
func renderKernelFrame(t *testing.T, view, path string) {
	t.Helper()
	env := newTestEnv(t, 1280, 800)
	defer env.close()

	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.Start(); err != nil {
		t.Fatalf("proxy start: %v", err)
	}
	defer proxy.Stop()
	if err := proxy.SelfTest(); err != nil {
		t.Fatalf("self test: %v", err)
	}

	for _, r := range []localcapture.Rule{
		{
			Name: "拦截广告", Enabled: true, Kind: localcapture.RuleBlock,
			Match:  localcapture.RuleMatch{Host: "ads.example.com", Path: "/track"},
			Status: 403,
		},
		{
			Name: "改写请求头", Enabled: true, Kind: localcapture.RuleRewrite,
			Match:      localcapture.RuleMatch{Host: "api.example.com"},
			SetHeaders: map[string]string{"X-Debug": "1"},
		},
		{
			Name: "本地映射", Enabled: false, Kind: localcapture.RuleMapLocal,
			Match:    localcapture.RuleMatch{Host: "example.com", Path: "/mock"},
			FilePath: "/tmp/mock.json", Status: 200,
		},
	} {
		if _, err := proxy.Rules.Upsert(r); err != nil {
			t.Fatalf("upsert rule %q: %v", r.Name, err)
		}
	}

	if view == "paused" {
		if _, err := proxy.Breakpoints.Upsert(localcapture.BreakpointRule{
			Name: "暂停写请求", Enabled: true, Phase: localcapture.BreakRequest,
		}); err != nil {
			t.Fatalf("upsert breakpoint: %v", err)
		}
		req, _ := http.NewRequest("POST", "http://api.example.com/v1/orders",
			strings.NewReader(`{"item":"widget","qty":2}`))
		req.Header.Set("Content-Type", "application/json")
		go func() {
			_, _, _ = proxy.Breakpoints.Intercept("request", 42, req, nil,
				[]byte(`{"item":"widget","qty":2}`))
		}()
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if proxy.Breakpoints.PendingCount() > 0 {
				break
			}
			time.Sleep(5 * time.Millisecond)
		}
		if proxy.Breakpoints.PendingCount() == 0 {
			t.Fatal("no pending exchange for the paused frame")
		}
		defer func() {
			for _, p := range proxy.Breakpoints.PendingList() {
				proxy.Breakpoints.Resolve(p.ID, localcapture.BreakDrop, localcapture.BreakEdit{})
			}
		}()
	}

	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.selected = 0
	c.loadedKey = ""
	c.setView(view)
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	// A tab header is measured text + SpaceMD*2. If the sum exceeds the
	// Tabs bounds the trailing views are silently clipped, which is exactly
	// what the first real frame exposed for "暂停".
	var tabsWidth float32
	for _, tab := range c.ex.viewTabs.List() {
		tabsWidth += env.cfg.TextRenderer.MeasureText(tab.Label, c.ex.viewTabs.FontSize()) + c.ex.viewTabs.TabPadding()*2
	}
	if b := env.tree.Get(c.ex.viewTabs.ElementID()).Layout().Bounds; tabsWidth > b.Width {
		t.Errorf("%s view: %d tab headers need %.0fpx but only %.0fpx is available; the last tab would be clipped",
			view, len(c.ex.viewTabs.List()), tabsWidth, b.Width)
	}

	var checks []struct {
		name string
		w    widget.Widget
	}
	switch view {
	case "rules":
		checks = []struct {
			name string
			w    widget.Widget
		}{
			{"rulesInfo", c.ex.rulesInfo},
			{"rulesTable", c.ex.rulesTable},
			{"ruleToggle", c.ex.ruleToggle},
			{"ruleDelete", c.ex.ruleDelete},
		}
	case "ws":
		checks = []struct {
			name string
			w    widget.Widget
		}{
			{"wsInfo", c.ex.wsInfo},
			{"wsRulesTable", c.ex.wsRulesTable},
			{"wsPayload", c.ex.wsPayload},
			{"wsDirection", c.ex.wsDirection},
			{"wsSend", c.ex.wsSend},
			{"wsRuleSave", c.ex.wsRuleSave},
			{"wsRuleDelete", c.ex.wsRuleDelete},
		}
	default:
		checks = []struct {
			name string
			w    widget.Widget
		}{
			{"pausedInfo", c.ex.pausedInfo},
			{"pausedTable", c.ex.pausedTable},
			{"pausedEditor", c.ex.pausedEditor},
			{"pausedContinue", c.ex.pausedContinue},
			{"pausedDrop", c.ex.pausedDrop},
		}
	}
	for _, item := range checks {
		b := env.tree.Get(item.w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s view: %s has empty bounds %.0fx%.0f", view, item.name, b.Width, b.Height)
		}
	}
	if view == "rules" {
		table := env.tree.Get(c.ex.rulesTable.ElementID()).Layout().Bounds
		toggle := env.tree.Get(c.ex.ruleToggle.ElementID()).Layout().Bounds
		del := env.tree.Get(c.ex.ruleDelete.ElementID()).Layout().Bounds
		if del.X < toggle.X+toggle.Width {
			t.Errorf("rules buttons overlap: toggle %.0f..%.0f, delete at %.0f",
				toggle.X, toggle.X+toggle.Width, del.X)
		}
		if del.X+del.Width > table.X+table.Width {
			t.Errorf("delete button overflows the detail column: %.0f..%.0f vs %.0f..%.0f",
				del.X, del.X+del.Width, table.X, table.X+table.Width)
		}
	}
	if view == "paused" {
		a := env.tree.Get(c.ex.pausedContinue.ElementID()).Layout().Bounds
		b := env.tree.Get(c.ex.pausedDrop.ElementID()).Layout().Bounds
		if b.X < a.X+a.Width {
			t.Errorf("paused action buttons overlap: continue %.0f+%.0f, drop at %.0f",
				a.X, a.Width, b.X)
		}
	}
	if view == "ws" {
		field := env.tree.Get(c.ex.wsPayload.ElementID()).Layout().Bounds
		dir := env.tree.Get(c.ex.wsDirection.ElementID()).Layout().Bounds
		if dir.X < field.X+field.Width {
			t.Errorf("WS payload and direction overlap: field %.0f+%.0f, direction at %.0f",
				field.X, field.Width, dir.X)
		}
		table := env.tree.Get(c.ex.wsRulesTable.ElementID()).Layout().Bounds
		if dir.X+dir.Width > table.X+table.Width {
			t.Errorf("WS direction button overflows the detail column")
		}
		prev := env.tree.Get(c.ex.wsSend.ElementID()).Layout().Bounds
		for _, w := range []*widget.Button{c.ex.wsRuleSave, c.ex.wsRuleDelete} {
			b := env.tree.Get(w.ElementID()).Layout().Bounds
			if b.X < prev.X+prev.Width {
				t.Errorf("WS action buttons overlap: previous %.0f+%.0f, next at %.0f",
					prev.X, prev.Width, b.X)
			}
			prev = b
		}
	}

	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if err := imagecapture.SavePNG(img, path); err != nil {
		t.Fatalf("save screenshot: %v", err)
	}
	t.Logf("%s frame saved: %s (%dx%d)", view, path, img.Bounds().Dx(), img.Bounds().Dy())
	if n := distinctColors(img); n < 20 {
		t.Errorf("%s frame looks blank: %d distinct colors", view, n)
	}
}

func TestWindowRulesFrame(t *testing.T) {
	renderKernelFrame(t, "rules", "/tmp/proxyware_rules.png")
}

func TestWindowPausedFrame(t *testing.T) {
	renderKernelFrame(t, "paused", "/tmp/proxyware_paused.png")
}

func TestWindowWSFrame(t *testing.T) {
	renderKernelFrame(t, "ws", "/tmp/proxyware_ws.png")
}
