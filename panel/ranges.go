package panel

import (
	"fmt"
	"time"

	"proxyware-lite/capture"
)

// The two sliders use display units, not wire units: milliseconds for latency
// and KiB for the response size. They are converted to time.Duration / bytes
// only once, when the filter is built.
const (
	durationMin float32 = 0
	durationMax float32 = 1000 // ms
	sizeMin     float32 = 0
	sizeMax     float32 = 512 // KiB
	rangeSlotW  float32 = 120
	// At 2x DPI an 8pt gap made a slider thumb visually touch the next
	// label. Keep a full 16pt between every group and the hint text.
	rangeGap  float32 = 16
	rangeMinW float32 = 200
)

// rangeGeom lays out the second toolbar row. The quick-filter buttons end at
// x=248 and the replay/export buttons start at replayX, so the sliders share
// whatever is left with the hint text. On a narrow window the hint disappears
// first; if even the sliders no longer fit, they are hidden rather than
// overlapping a button.
type rangeGeom struct {
	visible bool
	hintW   float32
	x       [4]float32 // duration label, duration track, size label, size track
	w       [4]float32
}

func computeRangeGeom(replayX float32) rangeGeom {
	g := rangeGeom{}
	avail := replayX - rangeGap - 248
	if avail < rangeMinW {
		g.hintW = avail
		return g
	}
	slot := (avail - 3*rangeGap) / 4
	if slot > rangeSlotW {
		slot = rangeSlotW
	}
	groupW := 4*slot + 3*rangeGap
	groupX := replayX - rangeGap - groupW
	g.hintW = groupX - rangeGap - 248
	for i := range g.x {
		g.x[i] = groupX
		g.w[i] = slot
	}
	offset := float32(0)
	for i := range g.x {
		if i > 0 {
			offset += rangeGap
		}
		g.x[i] += offset
		offset += slot
	}
	g.visible = true
	return g
}

// wireRanges connects the declarative sliders to the controller. The widgets
// own the low/high values; the controller never keeps a second copy.
func (c *Controller) wireRanges() {
	changed := func(_, _ float32) {
		c.refresh()
		c.tree.MarkDirty(c.tree.Root())
	}
	c.frame.durRange.OnChange(changed)
	c.frame.sizeRange.OnChange(changed)
}

// currentFilter merges the search box's structured query with the slider
// bounds. When both constrain the same axis the tighter bound wins, so the
// two inputs are AND'ed instead of one silently replacing the other.
func (c *Controller) currentFilter() capture.Filter {
	f := capture.ParseFilter(c.query)
	if c.frame == nil {
		return f
	}
	if low := c.frame.durRange.Low(); low > durationMin {
		if d := time.Duration(low) * time.Millisecond; d > f.MinDuration {
			f.MinDuration = d
		}
	}
	if high := c.frame.durRange.High(); high < durationMax {
		if d := time.Duration(high) * time.Millisecond; f.MaxDuration == 0 || d < f.MaxDuration {
			f.MaxDuration = d
		}
	}
	if low := c.frame.sizeRange.Low(); low > sizeMin {
		if n := int(low) * 1024; n > f.MinSize {
			f.MinSize = n
		}
	}
	if high := c.frame.sizeRange.High(); high < sizeMax {
		if n := int(high) * 1024; f.MaxSize == 0 || n < f.MaxSize {
			f.MaxSize = n
		}
	}
	return f
}

// rangeFilterActive reports whether any slider was moved away from its
// all-inclusive default, for the status-line marker and the tests.
func (c *Controller) rangeFilterActive() bool {
	if c.frame == nil {
		return false
	}
	return c.frame.durRange.Low() > durationMin ||
		c.frame.durRange.High() < durationMax ||
		c.frame.sizeRange.Low() > sizeMin ||
		c.frame.sizeRange.High() < sizeMax
}

func rangeLabel(prefix string, low, high, min, max float32, unit string) string {
	if low <= min && high >= max {
		return prefix + " 全部"
	}
	return fmt.Sprintf("%s %d-%d%s", prefix, int(low), int(high), unit)
}

// placeRanges assigns exact bounds on every frame and returns the width left
// for the hint text. Labels are plain Text widgets because RangeInput draws
// only its track and thumbs.
func (c *Controller) placeRanges(replayX, row2Y float32) float32 {
	e, f := c.ex, c.frame
	if e == nil || f == nil {
		return replayX - 260
	}
	g := computeRangeGeom(replayX)
	if !g.visible {
		c.set(e.durationLabel, 0, 0, 0, 0)
		c.set(e.sizeLabel, 0, 0, 0, 0)
		c.set(f.durRange, 0, 0, 0, 0)
		c.set(f.sizeRange, 0, 0, 0, 0)
		return g.hintW
	}
	c.set(e.durationLabel, g.x[0], row2Y+5, g.w[0], 22)
	c.set(f.durRange, g.x[1], row2Y+6, g.w[1], 20)
	c.set(e.sizeLabel, g.x[2], row2Y+5, g.w[2], 22)
	c.set(f.sizeRange, g.x[3], row2Y+6, g.w[3], 20)

	e.durationLabel.SetText(rangeLabel("耗时",
		f.durRange.Low(), f.durRange.High(), durationMin, durationMax, "ms"))
	e.sizeLabel.SetText(rangeLabel("大小",
		f.sizeRange.Low(), f.sizeRange.High(), sizeMin, sizeMax, "K"))
	return g.hintW
}
