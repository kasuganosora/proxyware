package panel

import (
	"fmt"
	"strings"

	"proxyware/capture"
)

// fitSnippetToEditor soft-wraps a generated snippet at word boundaries so
// the TextArea never has to hard-wrap a line in the middle of a quoted URL
// or a header value. It is display-only: CopySnippet still takes the exact
// kernel generator output, so the clipboard stays runnable in every
// language. The width is the same contentW the TextArea shaper uses.
func (c *Controller) fitSnippetToEditor(code string, contentW float32) string {
	if contentW <= 0 || c.cfg == nil || c.cfg.TextRenderer == nil {
		return code
	}
	width := func(s string) float32 {
		return c.cfg.TextRenderer.MeasureText(s, c.cfg.FontSize)
	}
	const indent = "  "
	out := make([]string, 0, 8)
	for _, line := range strings.Split(code, "\n") {
		if line == "" || width(line) <= contentW {
			out = append(out, line)
			continue
		}
		cur, prefix := "", ""
		for _, word := range strings.Fields(line) {
			cand := word
			if cur != "" {
				cand = cur + " " + word
			}
			if width(cand) <= contentW {
				cur = cand
				continue
			}
			if cur != "" {
				out = append(out, cur)
				cur = ""
			}
			prefix = indent
			cur = prefix + word
			// One token can still exceed a very narrow editor. Break it by
			// runes so no logical line is wider than the shaper's budget.
			for width(cur) > contentW && len([]rune(cur)) > 1 {
				r := []rune(cur)
				half := len(r) / 2
				out = append(out, string(r[:half]))
				cur = prefix + string(r[half:])
			}
		}
		if cur != "" {
			out = append(out, cur)
		}
	}
	return strings.Join(out, "\n")
}

// syncCodeEditorWidth re-fits the displayed snippet after a resize. Layout
// is the only place the editor's real bounds exist, and comparing the value
// first keeps SetValue from marking the tree dirty on every frame.
func (c *Controller) syncCodeEditorWidth() {
	if c.ex == nil || c.view != "code" || c.cfg == nil {
		return
	}
	contentW := c.ex.codeEditor.Bounds().Width - c.cfg.SpaceSM*2 - 4
	if contentW <= 0 {
		return
	}
	code, _ := c.currentSnippet()
	fitted := c.fitSnippetToEditor(code, contentW)
	if c.ex.codeEditor.Value() != fitted {
		c.ex.codeEditor.SetValue(fitted)
	}
}

// The code view is the GUI form of "Copy as ...": the same kernel generator
// feeds the editor, the clipboard action and the CLI, so they cannot drift.
func (c *Controller) currentSnippet() (string, string) {
	e := c.ex
	if e == nil {
		return "", ""
	}
	if c.selected < 0 || c.selected >= len(c.records) {
		return "", "请先选中一条会话再生成代码"
	}
	r := &c.records[c.selected]
	code, err := r.Snippet(e.codeLang)
	if err != nil {
		return "", err.Error()
	}
	return code, fmt.Sprintf("#%d · %s · %s %s", r.ID, e.codeLang.Label(), r.Method, shorten(r.Host, 30))
}

func (c *Controller) refreshCodeView() {
	code, info := c.currentSnippet()
	c.ex.codeEditor.SetValue(code)
	c.ex.codeInfo.SetText(info)
	c.ex.codeLangBtn.SetContent("语言：" + c.ex.codeLang.Label())
}

// CycleSnippetLanguage advances the generator and re-renders immediately.
func (c *Controller) CycleSnippetLanguage() {
	e := c.ex
	if e == nil {
		return
	}
	for i, k := range capture.SnippetKinds {
		if k == e.codeLang {
			e.codeLang = capture.SnippetKinds[(i+1)%len(capture.SnippetKinds)]
			break
		}
	}
	c.loadedKey = ""
	c.refreshCodeView()
	c.updateDetail()
	c.tree.MarkDirty(c.tree.Root())
}

// CopySnippet puts the currently shown code on the clipboard.
func (c *Controller) CopySnippet() {
	code, _ := c.currentSnippet()
	c.copyText(code, c.ex.codeLang.Label()+" 代码")
}
