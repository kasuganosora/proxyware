package panel

import (
	"strings"
	"testing"

	"proxyware/capture"
)

// The Timeline is the GUI surface of the kernel's httptrace breakdown. Both
// inspector views and the structured panel must react to it.
func TestKernelDiagnosticsRendersTimeline(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.refresh()
	r := c.records[0]
	if got := kernelDiagnostics(&r, false); strings.Contains(got, "── 时序") {
		t.Fatalf("session without a trace got an invented Timeline: %q", got)
	}
	r.Timing = &capture.Timing{
		DNS: 1.2, Connect: 3.4, TLS: 5.6,
		Send: 0.7, Wait: 8.9, Receive: 2.3,
	}
	got := kernelDiagnostics(&r, false)
	for _, want := range []string{
		"── 时序 (ms) ──", "DNS 1.2", "TCP 3.4", "TLS 5.6",
		"发送 0.7", "等待 8.9", "接收 2.3",
		"首字节 " + "19.8", "合计 22.1",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("Timeline is missing %q: %s", want, got)
		}
	}
	r.Timing.Reused = true
	if got := kernelDiagnostics(&r, true); !strings.Contains(got, "复用已有连接") {
		t.Errorf("reused connection not explained: %s", got)
	}
}

func TestDetailKeyIncludesTiming(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.refresh()
	c.selectRecordIndex(0)
	before := c.detailKey()
	c.records[0].Timing = &capture.Timing{Wait: 12.5}
	if got := c.detailKey(); got == before {
		t.Fatal("detail key ignored the arrival of the phase breakdown")
	}
}
