package panel

import (
	"fmt"
	"strings"

	"proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// The library's Descriptions now derives both its title band and its rows
// from widget.CompactRowHeight (12pt caption -> 24pt). Two columns keep the
// value half wide enough for a full host:port at 2x DPI; three columns
// clipped it to "127.0.0.1...". Six items occupy three rows, so one 24pt
// band + three 24pt rows = 96pt shows every pair without clipping.
const descPanelH float32 = 96

func (c *Controller) descVisible() bool {
	return c.frame != nil && c.frame.desc != nil &&
		c.selected >= 0 && c.selected < len(c.records) &&
		(c.view == "text" || c.view == "hex")
}

// syncDescriptions is deferred at the top of updateDetail so every early
// return (no selection, replay editor, aggregate views) clears the panel too.
// updateDetail runs on every frame for the replay form, hence the key guard:
// rebuilding the item slice each frame would allocate on every redraw.
func (c *Controller) syncDescriptions() {
	if !c.descVisible() {
		if c.descKey != "" {
			c.frame.desc.ClearItems()
			c.descKey = ""
		}
		return
	}
	r := &c.records[c.selected]
	d := c.frame.desc
	// Descriptions.Draw reserves 40% of each column for the label and
	// SpaceSM*2 for padding. Derive the value budget from the real bounds so
	// a host:port is clipped once at the right pixel, not twice (once by
	// shorten and again by the renderer). The width belongs in the cache key:
	// resizing must refit the values.
	b := d.Bounds()
	valueW := float32(0)
	if b.Width > 0 && d.Columns() > 0 {
		colW := b.Width / float32(d.Columns())
		valueW = colW - colW*0.4 - c.cfg.SpaceSM*2
	}
	key := fmt.Sprintf("%d|%s|%s|%s|%v|%d|%d|%s|%s|%.0f", r.ID, c.view, c.mode,
		r.Status, r.Duration, r.RespSize, r.ReqSize, r.Host, timingKey(r), valueW)
	if key == c.descKey {
		return
	}
	c.descKey = key
	d.ClearItems()
	add := func(label, value string) {
		d.AddItem(widget.DescriptionItem{Label: label, Value: c.fitText(value, valueW, c.cfg.FontSizeSm)})
	}
	add("会话", fmt.Sprintf("#%d", r.ID))
	add("方法", r.Method)
	add("状态", shortStatusLabel(r))
	add("主机", r.Host)
	add("耗时", r.DurationLabel())
	add("大小", r.SizeLabel())
}

// shortStatusLabel keeps the reason when it fits the value column and falls
// back to the bare status code otherwise. shorten(...,10) rendered
// "404 Not F…" — an ellipsis in a two-column summary reads as a bug even
// though the full reason is one line above in the inspector header.
func shortStatusLabel(r *capture.Record) string {
	label := r.StatusLabel()
	if i := strings.IndexByte(label, ' '); i > 0 {
		if len([]rune(label[i+1:])) > 10 {
			return label[:i]
		}
	}
	return label
}

// syncRequestHeaders fills the left pane's Key/Value table from the selected
// session's request headers. Only the rows that fit the widget's real
// header band and row rhythm are handed to it, so a denser library row
// height automatically shows more headers without a second hardcoded 36.
func (c *Controller) syncRequestHeaders() {
	d := c.frame.reqDesc
	if d == nil {
		return
	}
	if !c.splitPanesActive() || c.selected < 0 || c.selected >= len(c.records) {
		if c.reqKey != "" {
			d.ClearItems()
			c.reqKey = ""
		}
		return
	}
	r := &c.records[c.selected]
	b := d.Bounds()
	if b.Width <= 0 || b.Height <= 0 {
		return
	}
	colW := b.Width / float32(d.Columns())
	labelW := colW*0.4 - c.cfg.SpaceSM*2
	valueW := colW - colW*0.4 - c.cfg.SpaceSM*2
	rows := int((b.Height - d.HeaderHeight()) / d.RowHeight())
	if rows < 0 {
		rows = 0
	}
	key := fmt.Sprintf("%d|%d|%v|%.0f|%d", r.ID, len(r.ReqHeaders), r.ReqHeaders, valueW, rows)
	if key == c.reqKey {
		return
	}
	c.reqKey = key
	d.ClearItems()
	for i, h := range r.ReqHeaders {
		if i >= rows {
			break
		}
		d.AddItem(widget.DescriptionItem{
			Label: c.fitText(h.Key, labelW, c.cfg.FontSizeSm),
			Value: c.fitText(h.Value, valueW, c.cfg.FontSizeSm),
		})
	}
}
