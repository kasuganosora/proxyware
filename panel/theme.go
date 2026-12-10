package panel

import (
	uimath "github.com/kasuganosora/ui/math"
	"github.com/kasuganosora/ui/widget"
)

// Proxyman-like dark palette. Every widget in the tree derives its colours
// from widget.Config (Table tint, Input/TextArea fills, Button variants,
// Descriptions labels), so the theme lives in one place: the Config tokens
// here plus the matching CSS declarations in frameHTML.
var (
	bgPage    = uimath.ColorHex("#1E1E1E") // window / list canvas
	bgSurface = uimath.ColorHex("#252526") // inspector + widgets
	bgChrome  = uimath.ColorHex("#2D2D30") // toolbar, tab strip, status
	bgStatus  = uimath.ColorHex("#252526")
	lineClr   = uimath.ColorHex("#3E3E42")
	textMain  = uimath.ColorHex("#D4D4D4")
	textMuted = uimath.ColorHex("#8A8A8A")
	greenClr  = uimath.ColorHex("#34C759") // listening dot, 2xx badges
	redClr    = uimath.ColorHex("#FF6B6B")
	blueClr   = uimath.ColorHex("#4A8FE7")
	amberClr  = uimath.ColorHex("#E5A00D")
	accentClr = uimath.ColorHex("#3B7DD8") // selection + focus
)

// applyTheme writes the palette into the shared widget Config. Callers that
// keep their own Config copy (Table, Tabs) are derived after this runs.
func applyTheme(cfg *widget.Config) {
	cfg.BgColor = bgSurface
	cfg.TextColor = textMain
	cfg.TextSecondaryColor = textMuted
	cfg.BorderColor = lineClr
	cfg.PrimaryColor = accentClr
	cfg.HoverColor = blueClr
	cfg.ActiveColor = uimath.ColorHex("#2C5FA8")
	cfg.FocusBorderColor = accentClr
	cfg.DisabledColor = uimath.RGBA(0.6, 0.6, 0.6, 0.38)
	cfg.ErrorColor = redClr
	cfg.WarningColor = amberClr
	cfg.SuccessColor = greenClr
	cfg.MaskColor = uimath.RGBA(0, 0, 0, 0.55)
	cfg.ShadowColor = uimath.RGBA(0, 0, 0, 0.35)
}
