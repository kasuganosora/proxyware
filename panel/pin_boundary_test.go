package panel

import (
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// Pins are a kernel capability with a visible GUI surface: toggle the
// selected row, filter down to pins, and keep them when 清空 is pressed.
func TestPinButtonsDriveKernelAndClearKeepsPins(t *testing.T) {
	c := newKernelController(t)
	c.store.Add(&localcapture.Record{Method: "GET", Host: "a.example.com", Path: "/a", Status: "200"})
	c.store.Add(&localcapture.Record{Method: "GET", Host: "b.example.com", Path: "/b", Status: "200"})
	c.refresh()
	c.selected = 0
	c.setView("stats")
	c.place(1280, 800)
	id := c.records[c.selected].ID
	drainMessages(c)

	clickButton(t, c, c.ex.pinBtn.ElementID())
	if got := c.store.Snapshot()[0]; !got.Pinned {
		t.Fatal("pin button did not set the kernel flag")
	}
	if !strings.Contains(lastMessage(c), "已置顶") {
		t.Errorf("pin message = %q", lastMessage(c))
	}
	if got := c.ex.pinBtn.Content(); got != "取消置顶" {
		t.Errorf("pin button label = %q", got)
	}

	clickButton(t, c, c.ex.pinnedFilterBtn.ElementID())
	if c.query != "is:pinned" || c.search.Value() != "is:pinned" {
		t.Errorf("pinned filter query/widget = %q / %q", c.query, c.search.Value())
	}
	if len(c.visible) != 1 || !c.records[c.visible[0]].Pinned {
		t.Errorf("pinned filter visible = %v", c.visible)
	}

	c.setQuery("")
	drainMessages(c)
	clickButton(t, c, c.clearBtn.ElementID())
	c.refresh()
	if c.store.Len() != 1 || c.store.PinnedCount() != 1 {
		t.Fatalf("clear kept %d sessions (%d pinned)", c.store.Len(), c.store.PinnedCount())
	}
	if msg := lastMessage(c); !strings.Contains(msg, "保留 1 条置顶") {
		t.Errorf("clear message did not mention kept pins: %q", msg)
	}
	if diag := kernelDiagnostics(&c.records[0], false); !strings.Contains(diag, "已置顶") {
		t.Errorf("diagnostics omit the pin: %q", diag)
	}
	_ = id
}

// The fifth stats action row must stay inside the inspector and hidden while
// the JSON kernel editor owns that rectangle.
func TestPinButtonsLayoutInRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	store.Add(&localcapture.Record{Method: "GET", Host: "a.example.com", Path: "/a", Status: "200"})
	c, root := newController(t, env.tree, env.cfg, store,
		localcapture.NewProxy("127.0.0.1:0", store))
	c.refresh()
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	config := env.tree.Get(c.ex.configImportBtn.ElementID()).Layout().Bounds
	bottom := c.frame.metrics(1280, 800)
	limit := bottom.formY + bottom.formH
	for _, btn := range []*widget.Button{c.ex.pinBtn, c.ex.pinnedFilterBtn} {
		b := env.tree.Get(btn.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Fatalf("%q has empty bounds: %+v", btn.Content(), b)
		}
		if b.Y < config.Y+config.Height || b.Y+b.Height > limit {
			t.Errorf("%q escapes its row / inspector: %+v", btn.Content(), b)
		}
		if b.X+b.Width > bottom.formX+bottom.formW {
			t.Errorf("%q overflows the detail column: %+v", btn.Content(), b)
		}
		if env.cfg.TextRenderer != nil {
			if want := env.cfg.TextRenderer.MeasureText(btn.Content(), env.cfg.FontSize) +
				env.cfg.SpaceSM*2; want > b.Width {
				t.Errorf("%q needs %.0fpt but has %.0fpt", btn.Content(), want, b.Width)
			}
		}
	}
	c.kernelEditorMode = "config"
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	for _, btn := range []*widget.Button{c.ex.pinBtn, c.ex.pinnedFilterBtn} {
		if b := env.tree.Get(btn.ElementID()).Layout().Bounds; b.Width > 0 {
			t.Errorf("%q leaked over the kernel editor: %+v", btn.Content(), b)
		}
	}
}
