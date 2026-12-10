package panel

import (
	"strings"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// The Text inspector shows HTTP headers, a blank separator line, then the
// body. Only the body is JSON, so header lines such as
// "Content-Type: application/json" must never be coloured. The Proxyman-like
// dark inspector needs light syntax hues: the old ink-blue / forest-green
// palette was tuned for a white surface and disappeared on #252526.
var (
	jsonKeyColor     = uimath.ColorHex("#9CDCFE")
	jsonStringColor  = uimath.ColorHex("#CE9178")
	jsonNumberColor  = uimath.ColorHex("#B5CEA8")
	jsonLiteralColor = uimath.ColorHex("#C586C0")
)

// jsonLineSpans colours one JSON line. Start/End are half-open RUNE columns
// (see widget.PlainTextSpan), so the line is scanned as []rune throughout:
// byte offsets would split a multibyte key and shift every following span.
// It is pure because PlainTextView calls it for every visible line on every
// frame; it must not depend on mutable state or accumulate anything.
func jsonLineSpans(line string) []widget.PlainTextSpan {
	r := []rune(line)
	spans := make([]widget.PlainTextSpan, 0, 4)
	for i := 0; i < len(r); {
		ch := r[i]
		switch {
		case ch == '"':
			end, ok := scanJSONString(r, i)
			if !ok {
				i++
				continue
			}
			color := jsonStringColor
			if jsonKeyFollows(r, end) {
				color = jsonKeyColor
			}
			spans = append(spans, widget.PlainTextSpan{Start: i, End: end, Color: color})
			i = end
		case ch == '-' || (ch >= '0' && ch <= '9'):
			end := scanJSONNumber(r, i)
			if end > i {
				spans = append(spans, widget.PlainTextSpan{Start: i, End: end, Color: jsonNumberColor})
				i = end
			} else {
				i++
			}
		case isJSONIdentStart(ch):
			end := i
			for end < len(r) && isJSONIdentPart(r[end]) {
				end++
			}
			switch string(r[i:end]) {
			case "true", "false", "null":
				spans = append(spans, widget.PlainTextSpan{Start: i, End: end, Color: jsonLiteralColor})
			}
			i = end
		default:
			i++
		}
	}
	return spans
}

// scanJSONString returns the exclusive end index including the closing quote.
// An unterminated string yields no span rather than colouring the whole line.
func scanJSONString(r []rune, start int) (int, bool) {
	for i := start + 1; i < len(r); {
		if r[i] == '\\' {
			i += 2 // skip the escaped rune
			continue
		}
		if r[i] == '"' {
			return i + 1, true
		}
		i++
	}
	return start, false
}

func jsonKeyFollows(r []rune, from int) bool {
	for i := from; i < len(r); i++ {
		if r[i] != ' ' && r[i] != '\t' {
			return r[i] == ':'
		}
	}
	return false
}

func scanJSONNumber(r []rune, start int) int {
	i := start
	if r[i] == '-' {
		i++
	}
	digits := i
	for i < len(r) && r[i] >= '0' && r[i] <= '9' {
		i++
	}
	if i == digits {
		return start // a lone minus is not a number
	}
	if i < len(r) && r[i] == '.' {
		i++
		for i < len(r) && r[i] >= '0' && r[i] <= '9' {
			i++
		}
	}
	if i < len(r) && (r[i] == 'e' || r[i] == 'E') {
		i++
		if i < len(r) && (r[i] == '+' || r[i] == '-') {
			i++
		}
		for i < len(r) && r[i] >= '0' && r[i] <= '9' {
			i++
		}
	}
	return i
}

func isJSONIdentStart(ch rune) bool {
	return ch == '_' || (ch >= 'a' && ch <= 'z') ||
		(ch >= 'A' && ch <= 'Z') || ch > 0x7f
}

func isJSONIdentPart(ch rune) bool {
	return isJSONIdentStart(ch) || (ch >= '0' && ch <= '9')
}

// configureJSONHighlight decides whether the current inspector text carries a
// JSON body and where that body starts. updateDetail only calls it when the
// detail key changes, and the source-text guard makes repeated calls cheap.
func (c *Controller) configureJSONHighlight(bodyText, diagnostics string) {
	full := bodyText + diagnostics
	if full == c.jsonSource {
		return
	}
	c.jsonSource = full
	c.jsonHighlight = false
	c.jsonBodyLine = 0
	c.jsonBodyEndLine = 0
	if full == "" {
		return
	}
	lines := strings.Split(full, "\n")
	start := -1
	for i, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			start = i + 1
			break
		}
	}
	if start < 0 || start >= len(lines) {
		return
	}
	// The wire text ends with the body; kernelDiagnostics is appended after
	// it. Without this end line the highlighter also colours the numbers in
	// the Timeline / cookie / frame sections as if they were JSON tokens.
	end := strings.Count(bodyText, "\n") + 1
	if end > len(lines) {
		end = len(lines)
	}
	if end <= start || !capture.IsJSONBody(strings.Join(lines[start:end], "\n"), "") {
		return
	}
	c.jsonHighlight = true
	c.jsonBodyLine = start
	c.jsonBodyEndLine = end
}

// highlightLine is installed once as the PlainTextView highlighter. The line
// guard is what keeps HTTP headers uncoloured.
func (c *Controller) highlightLine(line int, text string) []widget.PlainTextSpan {
	if !c.jsonHighlight || line < c.jsonBodyLine || line >= c.jsonBodyEndLine {
		return nil
	}
	return jsonLineSpans(text)
}
