package panel

import (
	"fmt"
	"sort"
	"strings"
	"time"

	"proxyware/capture"

	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// Proxyman's Sequence view is a per-session waterfall. The ui library has no
// gantt widget, but PlainTextView's per-line coloured spans and OnLineClick
// give exactly the two behaviours this view needs: phase-coloured bars and a
// click-through to the session list. The phase values are the real httptrace
// breakdown, never an estimate.
const (
	waterfallBarWidth = 8
	waterfallPrefix   = 33 // "#" + %-3d + " " + %-6s + " " + %-20s + " "
)

var waterfallPhaseColors = []uimath.Color{
	uimath.ColorHex("#8A8F98"), // DNS
	uimath.ColorHex("#2B7FFF"), // TCP connect
	uimath.ColorHex("#8B5CF6"), // TLS handshake
	uimath.ColorHex("#00A870"), // send
	uimath.ColorHex("#F5A623"), // waiting (TTFB)
	uimath.ColorHex("#0052D9"), // receive
}

var waterfallFallbackColor = uimath.ColorHex("#646A73")
var waterfallSelectedColor = uimath.ColorHex("#0052D9")

func waterfallPhases(r *capture.Record) ([]float64, float64) {
	if t := r.Timing; t != nil {
		phases := []float64{t.DNS, t.Connect, t.TLS, t.Send, t.Wait, t.Receive}
		return phases, t.Total()
	}
	// Tunnels, rule-synthesised responses and older imports have no trace.
	// The measured wall-clock duration is still a truthful single bar.
	ms := float64(r.Duration) / float64(time.Millisecond)
	return []float64{0, 0, 0, 0, 0, ms}, ms
}

func waterfallDuration(r *capture.Record) float64 {
	_, total := waterfallPhases(r)
	return total
}

// waterfallKey makes the aggregate view refresh when the visible set, order,
// phase breakdown or selection changes even if the session count does not.
func (c *Controller) waterfallKey() string {
	var b strings.Builder
	for _, idx := range c.visible {
		if idx < 0 || idx >= len(c.records) {
			continue
		}
		r := &c.records[idx]
		phases, total := waterfallPhases(r)
		fmt.Fprintf(&b, "%d:%.3f:", r.ID, total)
		for _, p := range phases {
			fmt.Fprintf(&b, "%.3f,", p)
		}
		b.WriteByte('|')
	}
	fmt.Fprintf(&b, "#%d", c.selectedID())
	return b.String()
}

// refreshWaterfall builds one coloured line per visible session. c.visible is
// the same ordered set the table shows, so a line click maps back to a stable
// record ID rather than a drifting row index.
func (c *Controller) refreshWaterfall() {
	e := c.ex
	if e == nil || e.waterfall == nil {
		return
	}
	e.waterfallIDs = e.waterfallIDs[:0]
	e.waterfallSpans = make(map[int][]widget.PlainTextSpan)
	lines := make([]string, 0, len(c.visible))
	maxMS := 0.0
	for _, idx := range c.visible {
		if idx < 0 || idx >= len(c.records) {
			continue
		}
		if ms := waterfallDuration(&c.records[idx]); ms > maxMS {
			maxMS = ms
		}
	}
	for _, idx := range c.visible {
		if idx < 0 || idx >= len(c.records) {
			continue
		}
		r := &c.records[idx]
		phases, total := waterfallPhases(r)
		target := r.Host + r.Path
		if r.Tunnel {
			target = r.Host
		}
		prefix := fmt.Sprintf("#%-3d %-6s %-20s ", r.ID, shorten(r.Method, 6), shorten(target, 20))
		line := len(lines)
		e.waterfallIDs = append(e.waterfallIDs, r.ID)
		bar, spans := waterfallBar(prefix, phases, total, maxMS)
		suffix := fmt.Sprintf(" %6.1fms", total)
		lines = append(lines, prefix+bar+suffix)
		if len(spans) > 0 {
			e.waterfallSpans[line] = spans
		}
		if r.ID == c.selectedID() {
			e.waterfallSpans[line] = append([]widget.PlainTextSpan{
				{Start: 0, End: waterfallPrefix, Color: waterfallSelectedColor},
			}, e.waterfallSpans[line]...)
		}
	}
	e.waterfall.SetText(strings.Join(lines, "\n"))
	e.waterfallHeader = fmt.Sprintf("时序 · %d 条 · 最慢 %.1fms · %s",
		len(lines), maxMS, "点击行选中会话")
	e.waterfallInfo.SetText(e.waterfallHeader)
}

// waterfallBar allocates a fixed number of block glyphs proportionally to
// each phase's share of the slowest session, then colours each run by phase.
// A session with no trace gets one neutral bar; short phases that would round
// to zero still get one glyph so they remain visible in the sequence.
func waterfallBar(prefix string, phases []float64, total, maxMS float64) (string, []widget.PlainTextSpan) {
	if total <= 0 || maxMS <= 0 {
		return strings.Repeat(" ", waterfallBarWidth), nil
	}
	width := int(float64(waterfallBarWidth) * total / maxMS)
	if width < 1 {
		width = 1
	}
	if width > waterfallBarWidth {
		width = waterfallBarWidth
	}
	// Largest-remainder apportionment keeps the bar exactly `width` glyphs
	// wide even when there are more phases than glyphs, and never drops the
	// last (receive) phase just because it was rounded away.
	kept := make([]int, 0, len(phases))
	for i, ms := range phases {
		if ms > 0 {
			kept = append(kept, i)
		}
	}
	if len(kept) > width {
		bySize := append([]int(nil), kept...)
		sort.SliceStable(bySize, func(a, b int) bool {
			return phases[bySize[a]] > phases[bySize[b]]
		})
		keep := make(map[int]bool, width)
		for _, i := range bySize[:width] {
			keep[i] = true
		}
		out := kept[:0]
		for _, i := range kept {
			if keep[i] {
				out = append(out, i)
			}
		}
		kept = out
	}
	counts := make([]int, len(phases))
	frac := make([]float64, len(phases))
	used := 0
	scale := float64(width) / total
	for _, i := range kept {
		want := phases[i] * scale
		n := int(want)
		if n < 1 {
			n = 1
		}
		counts[i] = n
		frac[i] = want - float64(int(want))
		used += n
	}
	for used > width {
		best := -1
		for _, i := range kept {
			if counts[i] > 1 && (best < 0 || counts[i] > counts[best]) {
				best = i
			}
		}
		if best < 0 {
			break
		}
		counts[best]--
		used--
	}
	for used < width {
		best := -1
		for _, i := range kept {
			if best < 0 || frac[i] > frac[best] {
				best = i
			}
		}
		if best < 0 {
			break
		}
		counts[best]++
		frac[best] = -1
		used++
	}
	col := len([]rune(prefix))
	var spans []widget.PlainTextSpan
	var b strings.Builder
	traced := phases[0] > 0 || phases[1] > 0 || phases[2] > 0 ||
		phases[3] > 0 || phases[4] > 0
	for i, n := range counts {
		if n <= 0 {
			continue
		}
		color := waterfallFallbackColor
		if traced && i < len(waterfallPhaseColors) {
			color = waterfallPhaseColors[i]
		}
		spans = append(spans, widget.PlainTextSpan{
			Start: col, End: col + n, Color: color,
		})
		b.WriteString(strings.Repeat("█", n))
		col += n
	}
	if used < waterfallBarWidth {
		b.WriteString(strings.Repeat(" ", waterfallBarWidth-used))
	}
	return b.String(), spans
}

func (c *Controller) selectWaterfallLine(line int) {
	e := c.ex
	if e == nil || line < 0 || line >= len(e.waterfallIDs) {
		return
	}
	id := e.waterfallIDs[line]
	for i := range c.records {
		if c.records[i].ID == id {
			c.selectRecordIndex(i)
			return
		}
	}
}
