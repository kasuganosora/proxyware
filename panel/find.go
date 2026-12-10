package panel

import (
	"fmt"
	"strings"
)

// The find bar is always visible on the two body inspectors, so no hidden
// shortcut has to be discovered. It consumes a fixed-height row and both
// inspector surfaces are shifted down by exactly the same amount in place().
const findBarH = 34.0

func (c *Controller) findBarActive() bool {
	return c.ex != nil && (c.view == "text" || c.view == "hex")
}

func (c *Controller) setFindStatus(index, count int) {
	if c.ex == nil {
		return
	}
	if count <= 0 {
		c.ex.findInfo.SetText("")
		return
	}
	c.ex.findInfo.SetText(fmt.Sprintf("%d / %d", index+1, count))
}

// syncFindForView keeps one search term across Text ⇄ Hex. The ui library's
// find highlights are per-widget, so leaving the old widget highlighted would
// show matches on a surface that is no longer visible.
func (c *Controller) syncFindForView() {
	if c.ex == nil {
		return
	}
	if !c.findBarActive() {
		c.textView.ClearFind()
		c.hexView.ClearFind()
		c.setFindStatus(0, 0)
		return
	}
	if c.view == "hex" {
		c.textView.ClearFind()
	} else {
		c.hexView.ClearFind()
	}
	c.runFind(c.ex.findInput.Value())
}

// runFind is the single entry for typing and view switches. Text view uses
// PlainTextView's case-insensitive text search; Hex view searches literal
// bytes, with the library's hex notation ("48 65 6C", "0x48,0x65") available
// when the term contains a separator or a 0x prefix.
func (c *Controller) runFind(term string) {
	if c.ex == nil || !c.findBarActive() {
		return
	}
	c.ex.findActive = c.view == "text"
	n := 0
	if c.ex.findActive {
		n = c.textView.Find(term)
	} else if strings.ContainsAny(term, " \t,") || strings.HasPrefix(strings.ToLower(term), "0x") {
		n = c.hexView.FindHexString(term)
	} else {
		n = c.hexView.FindBytes([]byte(term))
	}
	if n == 0 {
		if strings.TrimSpace(term) == "" {
			c.setFindStatus(0, 0)
		} else {
			c.ex.findInfo.SetText("无匹配")
		}
	}
	c.tree.MarkDirty(c.tree.Root())
}

func (c *Controller) FindNext() {
	if c.ex == nil || !c.findBarActive() {
		return
	}
	if c.ex.findActive {
		c.textView.FindNext()
	} else {
		c.hexView.NextMatch()
	}
}

func (c *Controller) FindPrev() {
	if c.ex == nil || !c.findBarActive() {
		return
	}
	if c.ex.findActive {
		c.textView.FindPrev()
	} else {
		c.hexView.PrevMatch()
	}
}

func (c *Controller) ClearFind() {
	if c.ex == nil {
		return
	}
	c.ex.findInput.SetValue("")
	c.textView.ClearFind()
	c.hexView.ClearFind()
	c.setFindStatus(0, 0)
	c.tree.MarkDirty(c.tree.Root())
}
