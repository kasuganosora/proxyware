package panel

import "github.com/kasuganosora/ui/widget"

// Chrome typography follows the macOS HIG caption ladder: 11pt caption-1 for
// labels, buttons, tab headers and fields, 10pt caption-2 for secondary
// hints. Body content (PlainTextView, TextArea, Descriptions) keeps the page's
// 14/12pt tokens so the captured payload stays readable.
//
// Before this file every chrome widget inherited cfg.FontSize (14pt), which
// made a 24pt source-list row read like a form field and left the visual
// margin to a pane divider looking smaller than it was. The per-component
// overrides in ui v0.4.4 let the host set one caption scale without cloning
// the page Config (which also sizes menus, tooltips and dialogs).
const (
	chromeFont   float32 = 11
	chromeFontSm float32 = 10

	// chromeInset is the reading margin between a panel edge (window border,
	// vertical pane divider) and the first glyph of chrome text. 12pt is the
	// macOS "comfortable" content inset; 8pt was the tight spacing token.
	chromeInset float32 = widget.Space3
)

// applyChromeTypography is the single place that sizes dense chrome. It runs
// once, after every widget (including the extras layer) has been built, so a
// newly added button or field cannot silently keep a 14pt label.
func (c *Controller) applyChromeTypography() {
	captions := []struct {
		w    *widget.Text
		size float32
	}{
		{c.stateText, chromeFont},
		{c.statusText, chromeFontSm},
		{c.metaText, chromeFont},
		{c.metricsText, chromeFontSm},
		{c.hintText, chromeFontSm},
		{c.sidebarTitle, chromeFont},
		{c.sidebarSaved, chromeFont},
		{c.reqTabsText, chromeFontSm},
		{c.respTabsText, chromeFontSm},
	}
	for _, cap := range captions {
		cap.w.SetFontSize(cap.size)
	}

	widgets := append([]widget.Widget{}, c.ex.all...)
	widgets = append(widgets, c.replayWidgets...)
	widgets = append(widgets,
		c.toggleBtn, c.clearBtn, c.testBtn, c.search,
		c.filterAll, c.filterErr, c.filterTun, c.replayBtn, c.exportBtn,
		c.reqTab, c.respTab,
		c.sidebarAll, c.sidebarPin, c.sidebarDomains,
	)
	for _, w := range widgets {
		switch v := w.(type) {
		case *widget.Button:
			v.SetFontSize(chromeFont)
		case *widget.Input:
			v.SetFontSize(chromeFont)
		case *widget.Tabs:
			v.SetFontSize(chromeFont)
			// 8pt of air on both sides of each tab label, on the spacing grid.
			v.SetTabPadding(space2)
		case *widget.Text:
			// Every muted info/status caption used to be a hardcoded 12pt.
			// Caption-2 keeps them subordinate to the 11pt chrome labels.
			if v.FontSize() == 12 {
				v.SetFontSize(chromeFontSm)
			}
		}
	}

	// The Favorites source list is text-only: the button bounds start at the
	// panel edge so a hover highlight can span the full sidebar, and the
	// label inset is what produces the 12pt reading margin. Aligning it with
	// the captions above used to require three different x offsets.
	for _, b := range []*widget.Button{c.sidebarAll, c.sidebarPin, c.sidebarDomains} {
		b.SetLabelInset(chromeInset)
	}
	// Wide single-line fields get the same 12pt inset as the pane captions.
	// Narrow replay fields keep the library's 8pt default so a two-glyph
	// placeholder still has room at 2x DPI.
	c.search.SetContentInset(chromeInset)
	c.ex.findInput.SetContentInset(chromeInset)
}
