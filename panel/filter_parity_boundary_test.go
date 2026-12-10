package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

func filterParityController(t *testing.T) (*Controller, *localcapture.Store) {
	t.Helper()
	c := newKernelController(t)
	store := c.store
	for _, r := range []*localcapture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/json", Status: "200",
			Proto: "HTTP/1.1", Scheme: "http", Source: "proxy",
			RespHeaders: []localcapture.Header{{Key: "Content-Type", Value: "application/json"}},
			Tags:        []string{"重点"}},
		{Method: "GET", Host: "api.example.com", Path: "/html", Status: "200",
			Proto: "HTTP/2.0", Scheme: "https", MITM: true,
			RespHeaders: []localcapture.Header{{Key: "Content-Type", Value: "text/html"}},
			Tags:        []string{"slow"}},
		{Method: "GET", Host: "api.example.com", Path: "/plain", Status: "500",
			Proto: "HTTP/1.1", Scheme: "http"},
	} {
		store.Add(r)
	}
	c.refresh()
	c.setView("stats")
	c.place(1280, 800)
	return c, store
}

// The new structured keys are only useful if the GUI's one-click filter
// actually drives the same ParseFilter path as the search box and CLI.
func TestTagFilterButtonReachesStructuredFilter(t *testing.T) {
	c, _ := filterParityController(t)
	clickButton(t, c, c.ex.tagFilterBtn.ElementID())
	if c.query != "tag:重点" || c.search.Value() != "tag:重点" {
		t.Fatalf("query/widget disagree: %q / %q", c.query, c.search.Value())
	}
	if len(c.visible) != 1 {
		t.Fatalf("tag filter left %d visible rows", len(c.visible))
	}
	if got := c.records[c.visible[0]].Path; got != "/json" {
		t.Errorf("tag filter selected %q", got)
	}
	// The same setQuery entry point serves the other metadata keys.
	for _, tc := range []struct {
		query string
		path  string
	}{
		{"type:json", "/json"},
		{"protocol:h2", "/html"},
		{"flag:mitm", "/html"},
		{"flag:error", "/plain"},
	} {
		c.setQuery(tc.query)
		if len(c.visible) != 1 || c.records[c.visible[0]].Path != tc.path {
			t.Errorf("%q => visible %d, first %q", tc.query, len(c.visible),
				func() string {
					if len(c.visible) == 0 {
						return ""
					}
					return c.records[c.visible[0]].Path
				}())
		}
	}
}

func TestTagFilterButtonLayoutAndHiding(t *testing.T) {
	c, _ := filterParityController(t)
	m := c.frame.metrics(1280, 800)
	b := c.tree.Get(c.ex.tagFilterBtn.ElementID()).Layout().Bounds
	if b.Width <= 0 || b.Height <= 0 || b.X+b.Width > m.formX+m.formW+1 {
		t.Fatalf("tag filter button has no usable viewport: %+v", b)
	}
	for _, o := range []widget.Widget{c.ex.throttleBtn, c.ex.caPEMBtn, c.ex.kernelStateText2} {
		ob := c.tree.Get(o.ElementID()).Layout().Bounds
		if b.X < ob.X+ob.Width && b.X+b.Width > ob.X &&
			b.Y < ob.Y+ob.Height && b.Y+b.Height > ob.Y {
			t.Errorf("tag filter button overlaps a stats control: %+v vs %+v", b, ob)
		}
	}
	c.updateState()
	if got := c.hintText.Text(); !strings.Contains(got, "tag:重点") {
		t.Errorf("hint text does not advertise the new key: %q", got)
	}
	c.kernelEditorMode = "annotate"
	c.place(1280, 800)
	if got := c.tree.Get(c.ex.tagFilterBtn.ElementID()).Layout().Bounds; got.Width > 0 {
		t.Errorf("tag filter button still visible over the kernel editor: %+v", got)
	}
	c.kernelEditorMode = ""
	c.setView("code")
	c.place(1280, 800)
	if got := c.tree.Get(c.ex.tagFilterBtn.ElementID()).Layout().Bounds; got.Width > 0 {
		t.Errorf("tag filter button leaked into the code view: %+v", got)
	}
}


// The inspector must show the same MIME/protocol values the structured
// filter keys match, otherwise the filter bar and detail pane disagree.
func TestDiagnosticsShowFilterableMetadata(t *testing.T) {
	r := &localcapture.Record{
		Method: "GET", Host: "api.example.com", Status: "200",
		Proto: "HTTP/2.0", MITM: true,
		RespHeaders: []localcapture.Header{{Key: "Content-Type", Value: "application/json"}},
	}
	got := kernelDiagnostics(r, false)
	if !strings.Contains(got, r.ProtocolLabel()) || !strings.Contains(got, r.ContentTypeLabel()) {
		t.Fatalf("diagnostics omitted filterable metadata: %q", got)
	}
	if !r.Matches("type:json") || !r.Matches("protocol:h2") {
		t.Error("the displayed metadata does not match its own filter keys")
	}
}
