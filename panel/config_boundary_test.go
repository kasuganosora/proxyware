package panel

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

// A preset is Proxyman's "configuration set": the whole rule/breakpoint/
// decryption/throttle/tool state in one portable document. The GUI editor is
// the in-place path; the two file buttons are the portable path.
func TestConfigEditorAppliesWholeProxyConfig(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	c.proxy.SetMITMHosts([]string{"before.example.com"}, nil)
	if _, err := c.proxy.Rules.Upsert(capture.Rule{
		Name: "old", Kind: capture.RuleBlock, Enabled: true,
	}); err != nil {
		t.Fatal(err)
	}
	clickButton(t, c, c.ex.configBtn.ElementID())
	if c.kernelEditorMode != "config" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.kernelEditorHint(); got != configHint {
		t.Errorf("config editor hint = %q", got)
	}
	var live capture.ProxyConfig
	if err := json.Unmarshal([]byte(c.ex.kernelEditor.Value()), &live); err != nil {
		t.Fatalf("editor did not produce a ProxyConfig JSON document: %v", err)
	}
	if live.Version != capture.ConfigVersion || len(live.Rules) != 1 ||
		len(live.MITMAllow) != 1 || live.MITMAllow[0] != "before.example.com" {
		t.Fatalf("editor did not load the live ProxyConfig: %+v", live)
	}

	live.Rules = []capture.Rule{{
		ID: "rule-7", Name: "from-preset", Kind: capture.RuleRewrite, Enabled: true,
		SetRespHeaders: map[string]string{"X-Preset": "yes"},
	}}
	live.Breakpoints = []capture.BreakpointRule{{
		ID: "bp-9", Name: "preset-bp", Phase: capture.BreakRequest, Enabled: true,
	}}
	live.MITMAllow = []string{"after.example.com"}
	live.MITMBypass = []string{"bank.example.com"}
	live.Throttle = capture.Throttle{Latency: 25 * time.Millisecond}
	live.NoCaching, live.BlockCookies = true, true
	buf, err := json.Marshal(live)
	if err != nil {
		t.Fatal(err)
	}
	c.ex.kernelEditor.SetValue(string(buf))
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	got := c.proxy.Config()
	if len(got.Rules) != 1 || got.Rules[0].ID != "rule-7" ||
		got.Rules[0].SetRespHeaders["X-Preset"] != "yes" {
		t.Fatalf("ApplyConfig did not reach the rules: %+v", got.Rules)
	}
	if len(got.Breakpoints) != 1 || got.Breakpoints[0].ID != "bp-9" {
		t.Fatalf("ApplyConfig did not reach the breakpoints: %+v", got.Breakpoints)
	}
	allow, bypass := c.proxy.MITMHosts()
	if strings.Join(allow, ",") != "after.example.com" || strings.Join(bypass, ",") != "bank.example.com" {
		t.Fatalf("ApplyConfig did not reach the MITM scope: %v / %v", allow, bypass)
	}
	if c.proxy.Throttle().Latency != 25*time.Millisecond || !c.proxy.NoCaching() || !c.proxy.BlockCookies() {
		t.Fatalf("ApplyConfig did not reach throttle/tools: %+v", c.proxy.Config())
	}
	if msg := lastMessage(c); !strings.Contains(msg, "配置集已生效") {
		t.Fatalf("save feedback = %q", msg)
	}
	// A higher version or a malformed rule must leave the kernel untouched.
	clickButton(t, c, c.ex.configBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"version":99}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "config" || len(c.proxy.Config().Rules) != 1 {
		t.Fatal("invalid config closed the editor or changed the kernel")
	}
	c.ex.kernelEditor.SetValue(`{"rules":[`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "config" {
		t.Fatal("invalid JSON closed the editor")
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
}

func TestConfigFileButtonsRoundTripPreset(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	path := filepath.Join(t.TempDir(), "presets", "work.json")
	c.SetConfigFile(path)
	if c.ConfigFile() != path {
		t.Fatalf("config file setter did not take: %q", c.ConfigFile())
	}
	if err := c.proxy.ApplyConfig(capture.ProxyConfig{
		Version:  capture.ConfigVersion,
		Rules:    []capture.Rule{{ID: "rule-3", Name: "preset", Kind: capture.RuleBlock, Enabled: true}},
		Throttle: capture.Throttle{Latency: 10 * time.Millisecond}, NoCaching: true,
	}); err != nil {
		t.Fatal(err)
	}
	clickButton(t, c, c.ex.configExportBtn.ElementID())
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ExportConfig button did not write a preset: %v", err)
	}
	if !strings.Contains(string(data), `"rule-3"`) {
		t.Fatalf("exported preset lost the rules: %s", data)
	}
	// Wipe the live state, then load it back through the GUI button.
	if err := c.proxy.ApplyConfig(capture.ProxyConfig{Version: capture.ConfigVersion}); err != nil {
		t.Fatal(err)
	}
	if len(c.proxy.Config().Rules) != 0 {
		t.Fatal("wipe failed")
	}
	clickButton(t, c, c.ex.configImportBtn.ElementID())
	got := c.proxy.Config()
	if len(got.Rules) != 1 || got.Rules[0].ID != "rule-3" ||
		got.Throttle.Latency != 10*time.Millisecond || !got.NoCaching {
		t.Fatalf("ImportConfig button did not restore the preset: %+v", got)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已加载配置集") {
		t.Fatalf("import feedback = %q", msg)
	}
	// Missing file must report an error instead of silently resetting.
	c.SetConfigFile(filepath.Join(t.TempDir(), "missing.json"))
	clickButton(t, c, c.ex.configImportBtn.ElementID())
	if msg := lastMessage(c); !strings.Contains(msg, "加载配置集失败") {
		t.Fatalf("missing preset feedback = %q", msg)
	}
	if len(c.proxy.Config().Rules) != 1 {
		t.Fatal("missing preset cleared the live rules")
	}
}

func TestConfigButtonLayoutAndHiding(t *testing.T) {
	c := newKernelController(t)
	c.setView("stats")
	c.place(1280, 800)
	m := c.frame.metrics(1280, 800)
	buttons := []*widget.Button{c.ex.configBtn, c.ex.configExportBtn, c.ex.configImportBtn, c.ex.toolsBtn}
	for _, b := range buttons {
		got := c.tree.Get(b.ElementID()).Layout().Bounds
		if got.Width <= 0 || got.Height <= 0 ||
			got.X+got.Width > m.formX+m.formW+1 || got.Y+got.Height > m.formY+m.formH+1 {
			t.Fatalf("%q escapes the stats view: %+v", b.Content(), got)
		}
	}
	for i := 0; i < len(buttons); i++ {
		for j := i + 1; j < len(buttons); j++ {
			a := c.tree.Get(buttons[i].ElementID()).Layout().Bounds
			b := c.tree.Get(buttons[j].ElementID()).Layout().Bounds
			if a.X < b.X+b.Width && a.X+a.Width > b.X && a.Y < b.Y+b.Height && a.Y+a.Height > b.Y {
				t.Errorf("%q overlaps %q", buttons[i].Content(), buttons[j].Content())
			}
		}
	}
	c.kernelEditorMode = "config"
	c.place(1280, 800)
	for _, b := range buttons {
		if got := c.tree.Get(b.ElementID()).Layout().Bounds; got.Width > 0 {
			t.Errorf("%q still visible over the config editor: %+v", b.Content(), got)
		}
	}
	c.kernelEditorMode = ""
	c.setView("code")
	c.place(1280, 800)
	for _, b := range buttons {
		if got := c.tree.Get(b.ElementID()).Layout().Bounds; got.Width > 0 {
			t.Errorf("%q leaked into the code view", b.Content())
		}
	}
}

// A real Metal frame proves the config caption fits at 2x DPI and the new
// buttons render on the stats row instead of only existing in the tree.
func TestConfigEditorRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := capture.NewStore()
	proxy := capture.NewProxy("127.0.0.1:0", store)
	store.Add(&capture.Record{Method: "GET", Host: "api.example.com", Path: "/one", Status: "200"})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.refresh()
	c.setView("stats")
	clickButton(t, c, c.ex.configBtn.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	info := env.tree.Get(c.ex.kernelEditorInfo.ElementID()).Layout().Bounds
	if info.Width <= 0 {
		t.Fatalf("config caption has no viewport: %+v", info)
	}
	if env.cfg.TextRenderer != nil {
		want := env.cfg.TextRenderer.MeasureText(c.ex.kernelEditorInfo.Text(), c.ex.kernelEditorInfo.FontSize())
		if want > info.Width/2 {
			t.Errorf("config caption needs %.0fpx but only %.0fpx is usable", want, info.Width/2)
		}
	}
	env.renderFrames(root, 3)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_config.png"); err != nil {
		t.Fatal(err)
	}
	if n := distinctColors(img); n < 20 {
		t.Errorf("config frame looks blank: %d distinct colors", n)
	}
}
