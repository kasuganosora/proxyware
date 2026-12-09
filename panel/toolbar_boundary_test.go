package panel

import (
	"strings"
	"testing"
)

// The two toolbar buttons that had no regression at all: "清空" must reset
// every piece of GUI state pinned to kernel record IDs, and "自测请求" must
// guard the stopped-proxy case before touching the real capture pipeline.
func TestToolbarClearAndSelfTestButtonsReachKernel(t *testing.T) {
	c, store, _ := kernelSettingsController(t)
	c.setView("diff")
	id := c.records[0].ID
	c.ex.diffLeft, c.ex.diffRight = id, id
	c.LoadReplayRecord(c.records[0])
	c.edited[editKey(id, "response")] = []byte("edits")
	c.spoolBodies[id] = []byte("full body")
	c.refreshExtras()
	if c.rpFromID != id || len(c.edited) == 0 || len(c.spoolBodies) == 0 {
		t.Fatal("fixture did not pin GUI state to the kernel record")
	}

	drainMessages(c)
	clickButton(t, c, c.clearBtn.ElementID())
	if store.Len() != 0 {
		t.Fatalf("clear button left %d sessions", store.Len())
	}
	if c.ex.diffLeft != 0 || c.ex.diffRight != 0 || c.rpFromID != 0 ||
		len(c.edited) != 0 || len(c.spoolBodies) != 0 {
		t.Fatalf("clear button left stale GUI state: pins=%d/%d replay=%d edits=%d spool=%d",
			c.ex.diffLeft, c.ex.diffRight, c.rpFromID, len(c.edited), len(c.spoolBodies))
	}
	if msg := waitMessage(t, c); !strings.Contains(msg, "已清空") {
		t.Fatalf("clear feedback = %q", msg)
	}

	if c.proxy.Running() {
		t.Fatal("test fixture should have a stopped proxy")
	}
	clickButton(t, c, c.testBtn.ElementID())
	if msg := waitMessage(t, c); !strings.Contains(msg, "请先在工具栏启动抓包") {
		t.Fatalf("self-test button did not guard the stopped proxy: %q", msg)
	}
	// No session may be fabricated when the listener is down.
	if store.Len() != 0 {
		t.Fatal("self-test button created sessions without a running proxy")
	}
}
