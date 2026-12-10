package panel

import (
	"fmt"

	"proxyware/capture"
)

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
