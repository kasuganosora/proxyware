package panel

import (
	"strings"
	"testing"
)

// The control plane is a CLI-started capability, but a GUI-only operator must
// still be able to find it. CopyProxySetup is the GUI's visibility surface.
func TestCopyProxySetupReportsControlAPIState(t *testing.T) {
	c, clip := setupBoundaryController(t)
	c.SetControlAPI("127.0.0.1:18999")
	clickMenuItem(t, c, "复制代理 / CA 信息")
	if !strings.Contains(clip.clipboard, "http://127.0.0.1:18999/api/capabilities") {
		t.Fatalf("setup text hides the control API: %q", shorten(clip.clipboard, 400))
	}
	c.SetControlAPI("")
	clickMenuItem(t, c, "复制代理 / CA 信息")
	if !strings.Contains(clip.clipboard, "控制 API：未启用") {
		t.Errorf("setup text does not say the control API is off: %q", shorten(clip.clipboard, 400))
	}
}
