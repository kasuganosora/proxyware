package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kasuganosora/ui/core"
	uimath "github.com/kasuganosora/ui/math"

	localcapture "proxyware/capture"

	imagecapture "github.com/kasuganosora/ui/render/capture"
	"github.com/kasuganosora/ui/widget"
)

func kernelSettingsController(t *testing.T) (*Controller, *localcapture.Store, string) {
	t.Helper()
	c, _, dir := reportBoundaryController(t)
	c.SetCADir(filepath.Join(dir, "ca"))
	return c, c.store, dir
}

// Proxy.EnableMITM / DisableMITM were reachable only from -mitm at startup.
// The GUI toggle must reuse the same CA dir the CLI would have created.
func TestRuntimeMITMToggleUsesSharedCADir(t *testing.T) {
	c, _, dir := kernelSettingsController(t)
	c.setView("stats")
	clickButton(t, c, c.ex.mitmBtn.ElementID())
	if !c.proxy.MITMEnabled() || c.proxy.CA() == nil {
		t.Fatal("GUI toggle did not enable MITM")
	}
	if got := c.proxy.CA().CAPath(); !strings.HasPrefix(got, filepath.Join(dir, "ca")) {
		t.Fatalf("GUI created a different CA: %s", got)
	}
	if got := c.ex.mitmBtn.Content(); got != "关闭解密" {
		t.Fatalf("button label after enabling = %q", got)
	}
	if !strings.Contains(c.ex.kernelStateText.Text(), "已解密") ||
		!strings.Contains(c.ex.kernelStateText.Text(), c.proxy.CA().Fingerprint()[:12]) {
		t.Fatalf("kernel state text did not surface MITM/CA: %q", c.ex.kernelStateText.Text())
	}
	clickButton(t, c, c.ex.mitmBtn.ElementID())
	if c.proxy.MITMEnabled() {
		t.Fatal("second click did not disable MITM")
	}
	if got := c.ex.mitmBtn.Content(); got != "开启解密" {
		t.Fatalf("button label after disabling = %q", got)
	}
}

// SetMITMHosts had no GUI path and no getter. The editor must round-trip the
// kernel's live scope and reject malformed JSON without touching the kernel.
func TestMITMHostsEditorRoundTripsKernelScope(t *testing.T) {
	c, _, _ := kernelSettingsController(t)
	c.setView("stats")
	c.proxy.SetMITMHosts([]string{"api.example.com"}, []string{"bank.example.com"})
	clickButton(t, c, c.ex.mitmHostsBtn.ElementID())
	if c.kernelEditorMode != "mitm-hosts" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if got := c.ex.kernelEditor.Value(); !strings.Contains(got, "api.example.com") ||
		!strings.Contains(got, "bank.example.com") {
		t.Fatalf("editor did not load the live scope: %q", got)
	}
	c.ex.kernelEditor.SetValue(`{"allow":["", "new.example.com"],"bypass":["pin.example.com"]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	allow, bypass := c.proxy.MITMHosts()
	if len(allow) != 1 || allow[0] != "new.example.com" ||
		len(bypass) != 1 || bypass[0] != "pin.example.com" {
		t.Fatalf("kernel scope = allow %v / bypass %v", allow, bypass)
	}
	if c.kernelEditorMode != "" {
		t.Fatal("editor stayed open after a successful save")
	}
	// Bad JSON must not silently clear the scope.
	clickButton(t, c, c.ex.mitmHostsBtn.ElementID())
	c.ex.kernelEditor.SetValue(`{"allow": [`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	if c.kernelEditorMode != "mitm-hosts" {
		t.Fatal("invalid JSON closed the editor")
	}
	allow2, bypass2 := c.proxy.MITMHosts()
	if strings.Join(allow2, ",") != "new.example.com" || strings.Join(bypass2, ",") != "pin.example.com" {
		t.Fatal("invalid JSON changed the kernel scope")
	}
	if msg := lastMessage(c); !strings.Contains(msg, "JSON 有误") {
		t.Fatalf("invalid JSON feedback = %q", msg)
	}
	clickButton(t, c, c.ex.kernelCancel.ElementID())
	if c.kernelEditorMode != "" {
		t.Fatal("cancel did not close the editor")
	}
}

// Store.Annotate (note + arbitrary tags) was never reachable; the GUI only
// offered AddTag("重点"). Verify the editor writes to the kernel store and
// that the text inspector shows the result.
func TestAnnotateEditorReachesStoreAndInspector(t *testing.T) {
	c, store, _ := kernelSettingsController(t)
	store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com", Status: "200"})
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("stats")
	clickButton(t, c, c.ex.annotateBtn.ElementID())
	if c.kernelEditorMode != "annotate" {
		t.Fatalf("editor mode = %q", c.kernelEditorMode)
	}
	if !strings.Contains(c.ex.kernelEditorInfo.Text(), "#1") {
		t.Fatalf("editor caption does not name the record: %q", c.ex.kernelEditorInfo.Text())
	}
	c.ex.kernelEditor.SetValue(`{"note":"重点排查","tags":["重点"," retry ",""]}`)
	clickButton(t, c, c.ex.kernelSave.ElementID())
	r, ok := store.Get(1)
	if !ok {
		t.Fatal("record disappeared")
	}
	if r.Note != "重点排查" || len(r.Tags) != 2 || r.Tags[1] != "retry" {
		t.Fatalf("Annotate did not reach the store: note=%q tags=%v", r.Note, r.Tags)
	}
	c.setView("text")
	if !strings.Contains(c.textView.Text(), "重点排查") ||
		!strings.Contains(c.textView.Text(), "重点, retry") {
		t.Fatalf("inspector did not show the annotation: %q", shorten(c.textView.Text(), 300))
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已保存 #1") {
		t.Fatalf("feedback = %q", msg)
	}
}

// Restore / RestoreHAR replace the list instead of appending. The two GUI
// buttons must use those kernel methods, not ImportJSON / ImportHAR.
func TestReplaceImportButtonsUseRestoreSemantics(t *testing.T) {
	c, store, dir := kernelSettingsController(t)
	c.setView("stats")
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		store.Add(&localcapture.Record{Method: "GET", Host: host, Status: "200"})
	}
	c.refresh()
	jsonPath := filepath.Join(dir, "restore.json")
	if err := os.WriteFile(jsonPath, []byte(`[{"id":42,"method":"GET","host":"restored.example.com","status":"200"}]`), 0600); err != nil {
		t.Fatal(err)
	}
	c.SetSessionFile(jsonPath)
	clickButton(t, c, c.ex.restoreJSONBtn.ElementID())
	waitForStoreLen(t, store, 1)
	r := store.Snapshot()[0]
	if r.ID != 42 || r.Host != "restored.example.com" {
		t.Fatalf("Restore did not replace with the exported ID/host: %+v", r)
	}
	// Export a HAR of the current list, change the list, then replace-import it.
	clickMenuItem(t, c, "导出 HAR（全部）")
	waitForFile(t, c.harFile)
	store.Clear()
	store.Add(&localcapture.Record{Method: "POST", Host: "new.example.com", Status: "201"})
	c.refresh()
	clickButton(t, c, c.ex.restoreHARBtn.ElementID())
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		recs := store.Snapshot()
		if len(recs) == 1 && recs[0].Host == "restored.example.com" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	recs := store.Snapshot()
	if len(recs) != 1 || recs[0].Host != "restored.example.com" {
		t.Fatalf("RestoreHAR appended instead of replacing: %+v", recs)
	}
}

func waitForStoreLen(t *testing.T, s *localcapture.Store, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if s.Len() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("store has %d sessions, want %d", s.Len(), want)
}

// MITMEnabled, CA().Fingerprint, MITMHosts, SpoolDir and Timeout were kernel
// getters with no GUI reader at all.
func TestKernelStateTextSurfacesEveryGetter(t *testing.T) {
	c, _, dir := kernelSettingsController(t)
	c.proxy.Breakpoints.SetTimeout(77 * time.Second)
	if err := c.proxy.SetSpoolDir(filepath.Join(dir, "bodies")); err != nil {
		t.Fatal(err)
	}
	c.proxy.SetMITMHosts([]string{"one.example.com"}, []string{"two.example.com"})
	if err := c.proxy.EnableMITM(filepath.Join(dir, "ca")); err != nil {
		t.Fatal(err)
	}
	c.refresh() // drive refreshExtras -> updateKernelState
	got := c.ex.kernelStateText.Text() + " · " + c.ex.kernelStateText2.Text()
	for _, want := range []string{
		"已解密", c.proxy.CA().Fingerprint()[:12], "1m17s", "允许 1 / 绕过 1",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("kernel state missing %q: %q", want, got)
		}
	}
	if !strings.Contains(got, "落盘") {
		t.Fatalf("kernel state omits the spool dir: %q", got)
	}
}

// All new controls must actually be laid out and hittable in a real Metal
// frame, both in the button state and in the compact editor state.
func TestKernelSettingsRealFrame(t *testing.T) {
	env := newTestEnv(t, 1280, 800)
	defer env.close()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	store.Add(&localcapture.Record{Method: "GET", Host: "api.example.com", Status: "200"})
	c, root := newController(t, env.tree, env.cfg, store, proxy)
	c.SetCADir(t.TempDir())
	env.tree.SetLayout(env.tree.Root(), core.LayoutResult{Bounds: uimath.NewRect(0, 0, 1280, 800)})
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("stats")
	c.Layout(env.tree, root, float32(env.width), float32(env.height))

	buttons := map[string]*widget.Button{
		"restoreJSON": c.ex.restoreJSONBtn, "restoreHAR": c.ex.restoreHARBtn,
		"mitm": c.ex.mitmBtn, "mitmHosts": c.ex.mitmHostsBtn,
		"annotate": c.ex.annotateBtn, "flushSave": c.ex.flushSaveBtn,
		"caPEM": c.ex.caPEMBtn,
	}
	for name, btn := range buttons {
		b := env.tree.Get(btn.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("%s button has empty real-frame bounds", name)
		}
		if hit := env.tree.HitTest(b.X+b.Width/2, b.Y+b.Height/2); hit != btn.ElementID() {
			t.Errorf("%s button not hittable: %v", name, hit)
		}
	}
	if got := env.tree.Get(c.ex.kernelStateText.ElementID()).Layout().Bounds; got.Width <= 0 {
		t.Errorf("kernel state text has empty bounds: %+v", got)
	}
	if got := env.tree.Get(c.ex.kernelStateText2.ElementID()).Layout().Bounds; got.Width <= 0 {
		t.Errorf("kernel state line 2 has empty bounds: %+v", got)
	}
	env.renderFrames(root, 2)
	img, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img, "/tmp/proxyware_kernel_settings.png"); err != nil {
		t.Fatal(err)
	}

	clickButton(t, c, c.ex.mitmHostsBtn.ElementID())
	c.Layout(env.tree, root, float32(env.width), float32(env.height))
	for name, w := range map[string]widget.Widget{
		"editor": c.ex.kernelEditor, "save": c.ex.kernelSave,
		"cancel": c.ex.kernelCancel, "info": c.ex.kernelEditorInfo,
	} {
		b := env.tree.Get(w.ElementID()).Layout().Bounds
		if b.Width <= 0 || b.Height <= 0 {
			t.Errorf("editor %s has empty bounds: %+v", name, b)
		}
	}
	env.renderFrames(root, 2)
	img2, err := env.screenshot()
	if err != nil {
		t.Fatal(err)
	}
	if err := imagecapture.SavePNG(img2, "/tmp/proxyware_kernel_editor.png"); err != nil {
		t.Fatal(err)
	}
}

// FlushAutoSave and CACertPEM were kernel-only helpers with no production
// consumer. The stats-view buttons must reach them for real.
func TestFlushSaveAndCAPEMButtonsReachKernel(t *testing.T) {
	c, store, dir := kernelSettingsController(t)
	c.setView("stats")
	c.SetSessionFile(filepath.Join(dir, "sessions.json"))
	store.Add(&localcapture.Record{Method: "GET", Host: "a.example.com", Status: "200"})
	// Without auto-save the action must explain itself instead of succeeding.
	clickButton(t, c, c.ex.flushSaveBtn.ElementID())
	if msg := waitMessage(t, c); !strings.Contains(msg, "请先开启自动保存") {
		t.Fatalf("flush without auto-save said %q", msg)
	}
	clickMenuItem(t, c, "开启自动保存")
	_ = waitMessage(t, c)
	before := store.AutoSaveWrites()
	clickButton(t, c, c.ex.flushSaveBtn.ElementID())
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if store.AutoSaveWrites() > before {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if store.AutoSaveWrites() <= before {
		t.Fatal("FlushAutoSave was not called by the button")
	}
	if _, err := os.Stat(filepath.Join(dir, "sessions.json")); err != nil {
		t.Fatalf("flushed file is missing: %v", err)
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已立即保存") {
		t.Fatalf("flush feedback = %q", msg)
	}

	clickButton(t, c, c.ex.caPEMBtn.ElementID())
	if msg := lastMessage(c); !strings.Contains(msg, "请先开启 HTTPS 解密") {
		t.Fatalf("CA PEM without MITM said %q", msg)
	}
	if err := c.proxy.EnableMITM(c.caDir); err != nil {
		t.Fatal(err)
	}
	clickButton(t, c, c.ex.caPEMBtn.ElementID())
	if !strings.HasPrefix(c.ex.caPEMBtn.Content(), "复制 CA") {
		t.Fatal("button label changed unexpectedly")
	}
	// No clipboard platform in the test harness, so copyText falls back to a
	// message carrying a shortened preview of the PEM.
	if msg := lastMessage(c); !strings.Contains(msg, "BEGIN CERTIFICATE") {
		t.Fatalf("CA PEM did not reach copyText: %q", msg)
	}
}

// The status line and menu label read the kernel's auto-save state; a change
// made directly on the Store must be visible without ToggleAutoSave.
func TestAutoSaveStateComesFromKernelOnly(t *testing.T) {
	c, store, dir := kernelSettingsController(t)
	c.SetSessionFile(filepath.Join(dir, "sessions.json"))
	if err := store.EnableAutoSave(c.SessionFile()); err != nil {
		t.Fatal(err)
	}
	c.Layout(c.tree, nil, 1280, 800)
	if !strings.Contains(c.statusText.Text(), "自动保存") {
		t.Fatalf("status line missed kernel auto-save: %q", c.statusText.Text())
	}
	if !menuHasLabel(c, "关闭自动保存") {
		t.Fatal("menu label missed kernel auto-save")
	}
	store.DisableAutoSave()
	c.Layout(c.tree, nil, 1280, 800)
	if strings.Contains(c.statusText.Text(), "自动保存") {
		t.Fatalf("status line kept stale auto-save: %q", c.statusText.Text())
	}
	if !menuHasLabel(c, "开启自动保存") {
		t.Fatal("menu label kept stale auto-save")
	}
}
