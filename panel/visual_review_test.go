package panel

import (
	"fmt"
	"strings"
	"testing"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// Visual review guards: instead of eyeballing one screenshot, these walk the
// real 1280x800 Metal tree after Layout() and check the exact conditions the
// widgets use when they draw — text's maxWidth, button padding, TextArea's
// contentW and the Descriptions column split.

func visualReviewController(t *testing.T) (*Controller, *testEnv, *capture.Store, widget.Widget) {
	t.Helper()
	env := newTestEnv(t, 1280, 800)
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	for _, r := range []*capture.Record{
		{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200",
			Reason: "OK", RespSize: 120},
		{Method: "POST", Host: "api.example.com", Path: "/two", Status: "404",
			Reason: "Not Found", RespSize: 340},
		{Method: "GET", Host: "secure.example.com:8443", Path: "/x", Status: "401",
			Reason: "Unauthorized", RespSize: 98},
	} {
		store.Add(r)
	}
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	return c, env, store, root
}

func measureText(t *testing.T, env *testEnv, text string, size float32) float32 {
	t.Helper()
	if env.cfg.TextRenderer == nil {
		return 0
	}
	return env.cfg.TextRenderer.MeasureText(text, size)
}

// widget.Text draws through emitText, which adds size-specific tracking per
// glyph on top of MeasureText. Buttons and Descriptions call the drawer
// directly, so only Text needs this wider measurement.
func drawnTextWidth(t *testing.T, env *testEnv, text string, size float32) float32 {
	t.Helper()
	w := measureText(t, env, text, size)
	if n := len([]rune(text)); n > 1 {
		w += env.cfg.Tracking(size) * float32(n-1)
	}
	return w
}

// TextArea wraps by character, so a template line longer than contentW is
// split in the middle of a JSON key ("heade" / "rs": {}). No line of any
// editor document may need wrapping in the real frame.
func TestEditorDocumentsFitWithoutHardWrap(t *testing.T) {
	c, env, store, root := visualReviewController(t)
	defer env.close()
	_, err := c.proxy.Rules.Upsert(capture.Rule{
		ID: "rule-7", Name: "rewrite", Kind: capture.RuleRewrite, Enabled: true,
		SetRespHeaders: map[string]string{"X-Visual": "review"},
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = c.proxy.Breakpoints.Upsert(capture.BreakpointRule{
		Name: "pause", Enabled: true, Phase: capture.BreakRequest,
	})
	if err != nil {
		t.Fatal(err)
	}
	store.Add(&capture.Record{Method: "GET", Host: "x.example.com", Status: "200"})

	check := func(state string, area *widget.TextArea) {
		t.Helper()
		b := env.tree.Get(area.ElementID()).Layout().Bounds
		if b.Width <= 0 {
			t.Fatalf("%s: editor has no real-frame bounds", state)
		}
		contentW := b.Width - env.cfg.SpaceSM*2
		for _, line := range strings.Split(area.Value(), "\n") {
			if want := measureText(t, env, line, env.cfg.FontSize); want > contentW {
				t.Errorf("%s: line needs %.0fpt but only %.0fpt is usable (hard wrap): %q",
					state, want, contentW, line)
			}
		}
	}

	c.setView("rules")
	clickButton(t, c, c.ex.ruleNew.ElementID())
	c.Layout(env.tree, root, 1280, 800)
	check("rule template", c.ex.ruleEditor)

	c.setView("paused")
	clickButton(t, c, c.ex.breakRulesBtn.ElementID())
	c.Layout(env.tree, root, 1280, 800)
	check("breakpoint template", c.ex.ruleEditor)

	c.setView("stats")
	for _, mode := range []string{"mitm-hosts", "tools", "config", "annotate", "upstream"} {
		c.openKernelEditor(mode)
		c.Layout(env.tree, root, 1280, 800)
		check("kernel editor "+mode, c.ex.kernelEditor)
		if strings.Contains(c.ex.kernelEditor.Value(), "null") {
			t.Errorf("kernel editor %s renders empty lists as null: %q",
				mode, c.ex.kernelEditor.Value())
		}
		c.cancelKernelEditor()
	}
}

// A two-column summary must not ellipsise values that actually fit. The old
// shorten(...,10) rendered "404 Not F…" next to a host that fit fully.
func TestDescriptionsValuesFitTheirColumns(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	c.setView("text")
	for i := range c.records {
		c.selectRecordIndex(i)
		c.Layout(env.tree, root, 1280, 800)
		d := c.frame.desc
		b := env.tree.Get(d.ElementID()).Layout().Bounds
		if b.Width <= 0 {
			t.Fatal("descriptions panel has no real-frame bounds")
		}
		colW := b.Width / float32(d.Columns())
		avail := colW - colW*0.4 - env.cfg.SpaceSM*2
		r := &c.records[i]
		full := map[string]string{
			"会话": fmt.Sprintf("#%d", r.ID),
			"方法": r.Method,
			"状态": shortStatusLabel(r),
			"主机": r.Host,
			"耗时": r.DurationLabel(),
			"大小": r.SizeLabel(),
		}
		for _, item := range d.Items() {
			if want := measureText(t, env, item.Value, env.cfg.FontSizeSm); want > avail {
				t.Errorf("#%d %s value needs %.0fpt, only %.0fpt available: %q",
					i, item.Label, want, avail, item.Value)
			}
			// An ellipsis is legitimate only when the full value cannot fit;
			// "404 Not F…" was shortening a reason that had room.
			if strings.Contains(item.Value, "…") &&
				measureText(t, env, full[item.Label], env.cfg.FontSizeSm) <= avail {
				t.Errorf("#%d %s is ellipsised although %q fits: %q",
					i, item.Label, full[item.Label], item.Value)
			}
		}
	}
}

// Text.Draw passes bounds.Width as maxWidth; Button.draw reserves SpaceSM*2
// before the label. Walk every visible text and button in every view.
func TestAllViewsFitTextAndButtonLabels(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	for _, view := range []string{"text", "hex", "replay", "diff", "stats",
		"hosts", "rules", "paused", "code", "waterfall"} {
		c.setView(view)
		c.Layout(env.tree, root, 1280, 800)
		all := append([]widget.Widget{}, c.ex.all...)
		all = append(all, c.statusText, c.stateText, c.hintText,
			c.metaText, c.metricsText, c.title,
			// Window-bar buttons were missing from the original guard, so
			// "自测请求" silently clipped to "自测..." in a real frame.
			c.toggleBtn, c.clearBtn, c.testBtn, c.replayBtn, c.exportBtn,
			c.filterAll, c.filterErr, c.filterTun, c.reqTab, c.respTab)
		for _, w := range all {
			if w == nil {
				continue
			}
			b := env.tree.Get(w.ElementID()).Layout().Bounds
			if b.Width <= 0 {
				continue
			}
			switch v := w.(type) {
			case *widget.Text:
				if v.Text() == "" {
					continue
				}
				if want := drawnTextWidth(t, env, v.Text(), v.FontSize()); want > b.Width {
					t.Errorf("%s: text needs %.0fpt but has %.0fpt: %q",
						view, want, b.Width, v.Text())
				}
			case *widget.Button:
				want := measureText(t, env, v.Content(), v.FontSize()) + v.LabelInset()*2
				if want > b.Width {
					t.Errorf("%s: button %q needs %.0fpt but has %.0fpt",
						view, v.Content(), want, b.Width)
				}
			}
		}
	}
}

// A long host:port used to push the header past its bounds and lose the
// duration. Clipping the joined string by pixels leaves a dangling "·  …",
// so the header must drop whole trailing fields instead.
func TestInspectorHeaderKeepsWholeFields(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	c.setView("text")
	c.selectRecordIndex(2) // secure.example.com:8443 · 401 Unauthorized
	c.Layout(env.tree, root, 1280, 800)
	got := c.metricsText.Text()
	if strings.Contains(got, "…") || strings.HasSuffix(strings.TrimSpace(got), "·") {
		t.Errorf("header ends in a clipped fragment: %q", got)
	}
	if !strings.Contains(got, "secure.example.com:8443") || !strings.Contains(got, "401 Unauthorized") {
		t.Errorf("header dropped its most useful fields: %q", got)
	}
	if want := drawnTextWidth(t, env, got, c.metricsText.FontSize()); want > c.metricsText.Bounds().Width {
		t.Errorf("header needs %.0fpt but has %.0fpt: %q",
			want, c.metricsText.Bounds().Width, got)
	}
}

// The stats view is the densest surface: five four-button rows, two kernel
// state lines and the working-status line. Check the whole grid at once so a
// new button cannot silently land on top of a caption.
func TestStatsButtonGridHasNoCollisions(t *testing.T) {
	c, env, _, root := visualReviewController(t)
	defer env.close()
	c.setView("stats")
	c.Layout(env.tree, root, 1280, 800)
	rows := [][]*widget.Button{
		{c.ex.reportCSVBtn, c.ex.reportMDBtn, c.ex.importHARBtn, c.ex.deleteFilteredBtn},
		{c.ex.restoreJSONBtn, c.ex.restoreHARBtn, c.ex.mitmBtn, c.ex.mitmHostsBtn},
		{c.ex.flushSaveBtn, c.ex.caPEMBtn, c.ex.throttleBtn, c.ex.tagFilterBtn},
		{c.ex.toolsBtn, c.ex.configBtn, c.ex.configExportBtn, c.ex.configImportBtn},
		{c.ex.pinBtn, c.ex.pinnedFilterBtn, c.ex.filterPresetBtn, c.ex.upstreamBtn},
	}
	m := c.frame.metrics(1280, 800)
	for i, row := range rows {
		var prev uimath.Rect
		for j, btn := range row {
			b := env.tree.Get(btn.ElementID()).Layout().Bounds
			if b.Width <= 0 || b.Height <= 0 {
				t.Fatalf("row %d button %d has empty bounds", i, j)
			}
			if j > 0 && b.X < prev.X+prev.Width {
				t.Errorf("row %d: %q overlaps the previous button", i, btn.Content())
			}
			if b.Y+b.Height > m.formY+m.formH {
				t.Errorf("row %d button %q extends past the inspector bottom", i, btn.Content())
			}
			prev = b
		}
	}
	status := env.tree.Get(c.ex.proxyStateText.ElementID()).Layout().Bounds
	last := env.tree.Get(rows[4][3].ElementID()).Layout().Bounds
	if status.Y < last.Y+last.Height {
		t.Error("working-status line overlaps the last button row")
	}
	if status.Y+status.Height > m.formY+m.formH {
		t.Error("working-status line extends past the inspector bottom")
	}
	if got := c.ex.proxyStateText.Text(); strings.Contains(got, "绕 0") {
		t.Errorf("direct chain still shows a meaningless bypass count: %q", got)
	}
	// Editor mode keeps the first two rows as persistent quick actions and
	// replaces the lower three with the JSON document. Nothing may be drawn
	// underneath the editor, or the buttons show through its surface.
	c.openKernelEditor("upstream")
	c.Layout(env.tree, root, 1280, 800)
	editor := env.tree.Get(c.ex.kernelEditor.ElementID()).Layout().Bounds
	if editor.Width <= 0 || editor.Height <= 0 {
		t.Fatal("kernel editor has no real-frame bounds")
	}
	for i, row := range rows {
		for j, btn := range row {
			b := env.tree.Get(btn.ElementID()).Layout().Bounds
			visible := b.Width > 0 && b.Height > 0
			if i >= 2 && visible {
				t.Errorf("row %d button %d still visible in editor mode", i, j)
			}
			if visible && b.X < editor.X+editor.Width && b.X+b.Width > editor.X &&
				b.Y < editor.Y+editor.Height && b.Y+b.Height > editor.Y {
				t.Errorf("row %d button %q overlaps the JSON editor", i, btn.Content())
			}
		}
	}
}
