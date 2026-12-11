package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"
)

// The provenance keys are only worth having if the GUI search box drives the
// same ParseFilter path as the CLI, and the hint that advertises them is not
// clipped at 2x DPI.
func TestProvenanceFilterKeysReachVisibleRows(t *testing.T) {
	c := newKernelController(t)
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/first", Status: "200",
			ClientAddr: "127.0.0.1:52001", RuleHits: []string{"map-api"},
			Breakpoint: "bp-request", Tools: []string{localcapture.ToolNoCaching}},
		{Method: "GET", Host: "api.example.com", Path: "/second", Status: "200",
			ClientAddr: "192.168.1.9:52002", RuleHits: []string{"block-ads"},
			Breakpoint: "bp-response", Tools: []string{localcapture.ToolBlockCookies}},
		{Method: "GET", Host: "api.example.com", Path: "/plain", Status: "200"},
	} {
		c.store.Add(r)
	}
	c.refresh()
	c.place(1280, 800)

	for _, tc := range []struct{ query, path string }{
		{"client:127.0.0.1", "/first"},
		{"from:192.168", "/second"},
		{"rule:map-api", "/first"},
		{"bp:response", "/second"},
		{"tool:cookie", "/second"},
		{"tool:" + localcapture.ToolNoCaching, "/first"},
	} {
		c.setQuery(tc.query)
		if len(c.visible) != 1 || c.records[c.visible[0]].Path != tc.path {
			t.Errorf("%q => %d visible rows, first %q", tc.query, len(c.visible),
				func() string {
					if len(c.visible) == 0 {
						return ""
					}
					return c.records[c.visible[0]].Path
				}())
		}
		if c.query != tc.query || c.search.Value() != tc.query {
			t.Errorf("%q: query/widget disagree: %q / %q", tc.query, c.query, c.search.Value())
		}
	}

	c.setQuery("")
	c.setView("text")
	c.updateState()
	if hint := c.hintText.Text(); !strings.Contains(hint, "tag:重点") {
		t.Errorf("hint does not advertise the tag key: %q", hint)
	}
}

// At 2x DPI the shaper measures in physical pixels while Text gets a logical
// maxWidth, so only half the hint bounds are usable. Adding the provenance
// keys to the hint must not clip the older keys it advertises.
func TestProvenanceHintFitsInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	c, root := newController(t, env.tree, env.cfg,
		localcapture.NewStore(), localcapture.NewProxy("127.0.0.1:0", localcapture.NewStore()))
	c.setView("text")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	hint := c.hintText.Text()
	b := env.tree.Get(c.hintText.ElementID()).Layout().Bounds
	if b.Width <= 0 {
		t.Fatalf("hint has empty bounds at 1280x800: %+v", b)
	}
	if env.cfg.TextRenderer != nil {
		if want := env.cfg.TextRenderer.MeasureText(hint, c.hintText.FontSize()); want > b.Width/2 {
			t.Errorf("hint needs %.0fpx but only %.0fpx is usable: %q", want, b.Width/2, hint)
		}
	}
	if strings.Contains(hint, "flag:mitm") {
		t.Errorf("the old clipped key list is still in the hint: %q", hint)
	}
}
