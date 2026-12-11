package panel

import (
	"testing"

	localcapture "proxyware/capture"
)

// The config JSON editor owns the preset list; this button is the runtime
// surface for applying one, and its label must follow out-of-band imports.
func TestFilterPresetButtonCyclesSavedQueries(t *testing.T) {
	c := newKernelController(t)
	c.store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com",
		Path: "/json", Status: "200",
		RespHeaders: []localcapture.Header{{Key: "Content-Type", Value: "application/json"}}})
	c.store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com",
		Path: "/plain", Status: "500"})
	if err := c.proxy.SetFilterPresets([]localcapture.FilterPreset{
		{Name: "错误", Query: "status:500"},
		{Name: "JSON", Query: "type:json"},
	}); err != nil {
		t.Fatal(err)
	}
	c.refresh()
	c.setView("stats")
	c.place(1280, 800)
	drainMessages(c)

	clickButton(t, c, c.ex.filterPresetBtn.ElementID())
	if c.query != "status:500" || c.search.Value() != "status:500" {
		t.Fatalf("first cycle = %q / %q", c.query, c.search.Value())
	}
	if len(c.visible) != 1 || c.records[c.visible[0]].Status != "500" {
		t.Errorf("preset did not filter the rows: %v", c.visible)
	}
	if got := c.ex.filterPresetBtn.Content(); got != "错误" {
		t.Errorf("preset label = %q", got)
	}
	clickButton(t, c, c.ex.filterPresetBtn.ElementID())
	if c.query != "type:json" {
		t.Errorf("second cycle = %q", c.query)
	}
	clickButton(t, c, c.ex.filterPresetBtn.ElementID())
	if c.query != "status:500" {
		t.Errorf("cycle did not wrap: %q", c.query)
	}
}

func TestFilterPresetLabelTracksOutOfBandConfig(t *testing.T) {
	c := newKernelController(t)
	if err := c.proxy.ApplyConfig(func() localcapture.ProxyConfig {
		cfg := c.proxy.Config()
		cfg.Filters = []localcapture.FilterPreset{{Name: "错误", Query: "status:500"}}
		return cfg
	}()); err != nil {
		t.Fatal(err)
	}
	c.setView("stats")
	c.setQuery("status:500")
	if got := c.ex.filterPresetBtn.Content(); got != "错误" {
		t.Fatalf("initial label = %q", got)
	}
	cfg := c.proxy.Config()
	cfg.Filters = []localcapture.FilterPreset{{Name: "只看重点", Query: "tag:重点"}}
	if err := c.proxy.ApplyConfig(cfg); err != nil {
		t.Fatal(err)
	}
	// No Store notification fires for a config change; the signature check
	// in syncProxyState is the only thing that can clear a stale label.
	c.syncProxyState()
	if got := c.ex.filterPresetBtn.Content(); got != "筛选预设" {
		t.Errorf("label stale after config import: %q", got)
	}
	clickButton(t, c, c.ex.filterPresetBtn.ElementID())
	if c.query != "tag:重点" {
		t.Errorf("imported preset did not apply: %q", c.query)
	}
	if got := c.ex.filterPresetBtn.Content(); got != "只看重点" {
		t.Errorf("label did not follow the applied preset: %q", got)
	}
}

func TestFilterPresetButtonLayoutInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	if err := proxy.SetFilterPresets([]localcapture.FilterPreset{{Name: "错误", Query: "status:500"}}); err != nil {
		t.Fatal(err)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	btn := env.tree.Get(c.ex.filterPresetBtn.ElementID()).Layout().Bounds
	pin := env.tree.Get(c.ex.pinnedFilterBtn.ElementID()).Layout().Bounds
	m := c.frame.metrics(1280, 800)
	if btn.Width <= 0 || btn.Height <= 0 {
		t.Fatalf("preset button has empty bounds: %+v", btn)
	}
	if btn.X < pin.X+pin.Width || btn.X+btn.Width > m.formX+m.formW ||
		btn.Y+btn.Height > m.formY+m.formH {
		t.Errorf("preset button escapes the fifth row / inspector: %+v", btn)
	}
	if env.cfg.TextRenderer != nil {
		if want := env.cfg.TextRenderer.MeasureText(c.ex.filterPresetBtn.Content(), c.ex.filterPresetBtn.FontSize()) +
			c.ex.filterPresetBtn.LabelInset()*2; want > btn.Width {
			t.Errorf("preset label needs %.0fpt but has %.0fpt", want, btn.Width)
		}
	}
	c.kernelEditorMode = "config"
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	if b := env.tree.Get(c.ex.filterPresetBtn.ElementID()).Layout().Bounds; b.Width > 0 {
		t.Errorf("preset button leaked over the editor: %+v", b)
	}
}
