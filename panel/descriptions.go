package panel

import (
	"fmt"

	"github.com/kasuganosora/ui/widget"
)

// Descriptions.Draw uses a 36px title band plus one 36px row per column
// group. Two columns keep the value half wide enough for a full host:port at
// 2x DPI; three columns clipped it to "127.0.0.1...". Six items then occupy
// three rows, so 144px shows every pair without clipping the last row.
const descPanelH float32 = 144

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
	key := fmt.Sprintf("%d|%s|%s|%s|%v|%d|%d|%s|%s", r.ID, c.view, c.mode,
		r.Status, r.Duration, r.RespSize, r.ReqSize, r.Host, timingKey(r))
	if key == c.descKey {
		return
	}
	c.descKey = key
	d := c.frame.desc
	d.ClearItems()
	add := func(label, value string) {
		d.AddItem(widget.DescriptionItem{Label: label, Value: value})
	}
	add("会话", fmt.Sprintf("#%d", r.ID))
	add("方法", shorten(r.Method, 8))
	add("状态", shorten(r.StatusLabel(), 10))
	add("主机", shorten(r.Host, 16))
	add("耗时", shorten(r.DurationLabel(), 9))
	add("大小", shorten(r.SizeLabel(), 9))
}
