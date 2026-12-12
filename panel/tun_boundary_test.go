package panel

import (
	"strings"
	"testing"

	"proxyware/capture"

	"github.com/kasuganosora/ui/widget"
)

// "TUN 设置" is the GUI surface for global capture. It must round-trip the
// live kernel config, reject bad JSON without clearing it, and never open a
// device implicitly from the UI thread.
func TestTUNEditorRoundTripsKernelConfig(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	clickButton(t, c, c.ex.tunBtn.ElementID())
	if c.kernelEditorMode != "tun" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.kernelEditorHint(); got != tunHint {
		t.Errorf("editor hint = %q", got)
	}
	initial := c.ex.kernelEditor.Value()
	for _, want := range []string{`"enabled": false`, `"name"`, `"address"`, `"mtu"`, `"dns"`, `"routes"`,
		`"exclude"`, `"interface"`, `"inbound"`, `"outbound"`} {
		if !strings.Contains(initial, want) {
			t.Errorf("editor did not prefill %q: %s", want, initial)
		}
	}
	c.ex.kernelEditor.SetValue(`{"enabled":true,"name":"tun-gui","address":"198.18.9.1/24","mtu":1400,"dns":["1.1.1.1"],"routes":["10.0.0.0/8"],"exclude":["192.0.2.1"],"inbound":[{"action":"block","ports":["80"]}],"outbound":[{"action":"direct","hosts":["*.example.com"]}]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	got := c.proxy.TUN()
	if !got.Enabled || got.Name != "tun-gui" || got.MTU != 1400 || got.Gateway() != "198.18.9.1" {
		t.Fatalf("save did not reach the kernel: %+v", got)
	}
	if len(got.Exclude) != 1 || len(got.Inbound) != 1 || len(got.Outbound) != 1 {
		t.Errorf("editor dropped exclusions or rules: %+v", got)
	}
	if rt := c.proxy.TUNStatus(); rt.Running || rt.State != "未启动" {
		t.Errorf("GUI save opened a device: %+v", rt)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "TUN 配置已保存") {
		t.Errorf("save feedback = %q", msg)
	}
	if !strings.Contains(c.ex.proxyStateText.Text(), "TUN 未启动") {
		t.Errorf("working-status row ignored TUN: %q", c.ex.proxyStateText.Text())
	}
	// A bad device name must not silently disable the config.
	clickButton(t, c, c.ex.tunBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"enabled":true,"name":"bad/name"}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "tun" || !c.proxy.TUN().Enabled {
		t.Fatal("invalid TUN closed the editor or cleared the config")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "未生效") {
		t.Errorf("invalid save feedback = %q", msg)
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
}

// A TUN config set from the CLI or a test must refresh the status row even
// though no Store notification fires. kernelStateSignature is that bridge.
func TestTUNStatusTracksOutOfBandChange(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.refresh()
	before := c.kernelStateSignature()
	cfg := capture.DefaultTUNConfig()
	cfg.Enabled = true
	cfg.MTU = 1300
	if err := c.proxy.SetTUN(cfg); err != nil {
		t.Fatal(err)
	}
	if c.kernelStateSignature() == before {
		t.Error("kernelStateSignature ignored the TUN config")
	}
	c.syncProxyState()
	if got := c.ex.proxyStateText.Text(); !strings.Contains(got, "TUN 未启动") {
		t.Errorf("status stale after out-of-band change: %q", got)
	}
	st := c.proxy.Status()
	if st.TUNState != "未启动" || st.TUN.MTU != 1300 {
		t.Errorf("aggregated status = %+v", st)
	}
}

// The physical egress and rule counts are out-of-band kernel state. The
// working-status row must notice them even when the listener never changes.
func TestTUNStatusTracksEgressAndRuleCounts(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.refresh()
	first := capture.DefaultTUNConfig()
	first.Enabled = true
	first.Exclude = []string{"192.0.2.1"}
	if err := c.proxy.SetTUN(first); err != nil {
		t.Fatal(err)
	}
	c.syncProxyState()
	before := c.kernelStateSignature()
	if c.lastKernelState != before {
		t.Fatal("signature not settled after the first config")
	}
	second := first
	second.Exclude = []string{"192.0.2.1", "192.0.2.0/24"}
	second.Inbound = []capture.TUNRule{{Action: capture.TUNRuleDirect, Ports: []string{"443"}}}
	if err := c.proxy.SetTUN(second); err != nil {
		t.Fatal(err)
	}
	if c.kernelStateSignature() == before {
		t.Error("kernelStateSignature ignored exclusions and rule counts")
	}
	c.syncProxyState()
	if msg := c.ex.proxyStateText.Text(); !strings.Contains(msg, "TUN") {
		t.Errorf("status row lost TUN state: %q", msg)
	}
	// Saving from the editor must tell the operator which physical interface
	// the loop guard pinned, or that none could be found.
	clickButton(t, c, c.ex.tunBtn.ElementID())
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if msg := lastMessage(c); !strings.Contains(msg, "出口") {
		t.Errorf("save feedback hides the egress: %q", msg)
	}
}

// The new button shares the fifth stats row. Adding it must not push a label
// outside its bounds or collide with the neighbouring kernel buttons.
func TestTUNButtonFitsTheStatsGrid(t *testing.T) {
	for _, size := range [][2]float32{{1280, 800}, {1024, 700}, {900, 600}} {
		c := newKernelController(t)
		c.setView("stats")
		c.place(size[0], size[1])
		b := c.ex.tunBtn
		r := c.tree.Get(b.ElementID()).Layout().Bounds
		if r.Width <= 0 || r.X < 0 || r.X+r.Width > size[0] || r.Y+r.Height > size[1] {
			t.Errorf("%.0fx%.0f: TUN button bounds = %+v", size[0], size[1], r)
		}
		for _, other := range []*widget.Button{c.ex.pinBtn, c.ex.upstreamBtn, c.ex.configBtn} {
			o := c.tree.Get(other.ElementID()).Layout().Bounds
			if o.Width <= 0 {
				continue
			}
			if r.X < o.X+o.Width && r.X+r.Width > o.X &&
				r.Y < o.Y+o.Height && r.Y+r.Height > o.Y {
				t.Errorf("%.0fx%.0f: TUN button %+v overlaps %+v", size[0], size[1], r, o)
			}
		}
	}
}
