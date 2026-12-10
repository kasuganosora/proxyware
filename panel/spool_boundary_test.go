package panel

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	localcapture "proxyware/capture"

	"github.com/kasuganosora/ui/core"
	"github.com/kasuganosora/ui/event"
	"github.com/kasuganosora/ui/widget"
)

// spoolBoundaryController wires a real store + proxy spool dir to a real
// controller, so every assertion below crosses the kernel/GUI boundary.
func spoolBoundaryController(t *testing.T) (*Controller, *localcapture.Store, string) {
	t.Helper()
	tree := core.NewTree()
	cfg := widget.DefaultConfig()
	store := localcapture.NewStore()
	proxy := localcapture.NewProxy("127.0.0.1:0", store)
	dir := t.TempDir()
	if err := proxy.SetSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	c, _ := newController(t, tree, cfg, store, proxy)
	return c, store, dir
}

func spoolFile(t *testing.T, dir string, full []byte) string {
	t.Helper()
	path := filepath.Join(dir, "proxyware-body-boundary.bin")
	if err := os.WriteFile(path, full, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func spoolRecord(t *testing.T, dir string, full []byte) *localcapture.Record {
	t.Helper()
	return &localcapture.Record{
		Method: "GET", Host: "big.example.com", Path: "/blob", Status: "200",
		RespRaw:   append([]byte(nil), full[:localcapture.MaxBodyBytes]...),
		RespTrunc: true, RespSize: len(full), BodyPath: spoolFile(t, dir, full),
	}
}

func menuItemState(t *testing.T, c *Controller, label string) (bool, bool) {
	t.Helper()
	c.buildContextMenu()
	for _, it := range c.ex.ctxMenu.Items() {
		if it.Label == label {
			return true, it.Disabled
		}
	}
	return false, false
}

func spoolTail(n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte('A' + i%26)
	}
	return out
}

// The kernel's full-body spool was previously unreachable from the GUI: the
// inspector always showed the 16K preview and only printed the file path.
func TestSpoolFullBodyReachesInspectorFromMenu(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	full := append(bytes.Repeat([]byte{0x5A}, localcapture.MaxBodyBytes+1024), spoolTail(64)...)
	rec := spoolRecord(t, dir, full)
	store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("hex")

	if got := c.hexView.Data(); len(got) != localcapture.MaxBodyBytes {
		t.Fatalf("before the action hex should show the capped preview, got %d bytes", len(got))
	}
	if !strings.Contains(c.textView.Text(), "[truncated") {
		t.Fatalf("before the action text should mark truncation: %q", shorten(c.textView.Text(), 120))
	}

	c.ex.menuRecord = rec.ID
	found, disabled := menuItemState(t, c, "载入完整响应体")
	if !found || disabled {
		t.Fatalf("menu item found=%v disabled=%v", found, disabled)
	}
	clickMenuItem(t, c, "载入完整响应体")

	if got := c.hexView.Data(); !bytes.Equal(got, full) {
		t.Fatalf("hex view shows %d bytes after load, want the full %d", len(got), len(full))
	}
	text := c.textView.Text()
	if strings.Contains(text, "[truncated") {
		t.Fatal("text inspector still marks a full body as truncated")
	}
	if !strings.Contains(text, string(spoolTail(64))) {
		t.Fatal("text inspector does not contain the tail that was beyond the preview cap")
	}
	if c.mode != "response" {
		t.Fatalf("mode=%q, loading a full response body must select the response half", c.mode)
	}
	if !strings.Contains(c.metricsText.Text(), "完整体") {
		t.Fatalf("header did not surface the loaded full body: %q", c.metricsText.Text())
	}
	if msg := lastMessage(c); !strings.Contains(msg, "已载入") {
		t.Fatalf("feedback = %q", msg)
	}
}

// An imported session JSON can carry any absolute BodyPath. The guarded
// kernel reader and the cleanup guard must agree, and the GUI entry must be
// disabled rather than reading a foreign file.
func TestSpoolBoundaryGuardRejectsForeignBodyPath(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	outside := filepath.Join(t.TempDir(), "private.bin")
	secret := []byte("not-a-proxyware-spool-file")
	if err := os.WriteFile(outside, secret, 0600); err != nil {
		t.Fatal(err)
	}
	r := &localcapture.Record{
		Method: "GET", Host: "imported.example.com", Path: "/", Status: "200",
		RespRaw: []byte("preview"), RespTrunc: true, BodyPath: outside,
	}
	store.Add(r)
	c.refresh()
	c.selectRecordIndex(0)

	if c.store.HasSpooledBody(r) {
		t.Fatal("foreign BodyPath passed the spool guard")
	}
	if got, err := c.store.SpooledBody(r); err == nil || got != nil {
		t.Fatalf("foreign file was read: err=%v len=%d", err, len(got))
	}
	c.ex.menuRecord = r.ID
	found, disabled := menuItemState(t, c, "载入完整响应体")
	if !found || !disabled {
		t.Fatalf("GUI entry for a foreign path: found=%v disabled=%v", found, disabled)
	}
	if err := c.loadSpooledBody(r.ID); err == nil {
		t.Fatal("GUI action silently succeeded on a foreign path")
	}
	if len(c.spoolBodies) != 0 {
		t.Fatal("foreign body entered the GUI cache")
	}
	// Deleting the imported session must not delete the foreign file either:
	// read and delete share the exact same spoolPathAllowed guard.
	store.Delete(r.ID)
	c.refresh()
	if _, err := os.Stat(outside); err != nil {
		t.Fatalf("foreign file was deleted by session cleanup: %v", err)
	}
	_ = dir
}

// A deleted / trimmed session loses its spool file; the cached full body must
// go away too, or the inspector keeps showing bytes for a dead session.
func TestSpoolBodyCacheIsPrunedWithSession(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	full := bytes.Repeat([]byte{0x31}, localcapture.MaxBodyBytes+512)
	rec := spoolRecord(t, dir, full)
	store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)
	if err := c.loadSpooledBody(rec.ID); err != nil {
		t.Fatal(err)
	}
	if len(c.hexView.Data()) != len(full) {
		t.Fatal("full body was not displayed")
	}
	store.Delete(rec.ID)
	c.refresh()
	if len(c.spoolBodies) != 0 {
		t.Fatalf("cache still holds %d entries after the session was deleted", len(c.spoolBodies))
	}
	if got := c.hexView.Data(); len(got) != 0 {
		t.Fatalf("inspector still shows %d bytes for a deleted session", len(got))
	}
}

// The Text inspector must decode the *complete* stream. A capped gzip preview
// cannot be decompressed at all, so this proves the full-body text path is
// wired to the kernel decoder rather than to the preview renderer.
func TestSpoolFullBodyTextDecodesCompleteGzipStream(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	plain := append(bytes.Repeat([]byte("payload "), 4000), []byte("FINAL-TAIL")...)
	var zipped bytes.Buffer
	// NoCompression keeps the fixture larger than the preview cap; the point
	// is a complete stream, not a compression ratio.
	zw, err := gzip.NewWriterLevel(&zipped, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(plain); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	full := zipped.Bytes()
	if len(full) <= localcapture.MaxBodyBytes {
		t.Fatal("gzip fixture is too small to exercise the cap")
	}
	rec := spoolRecord(t, dir, full)
	rec.RespHeaders = []localcapture.Header{{Key: "Content-Encoding", Value: "gzip"}}
	store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)

	// decodeOne tolerates a truncated gzip stream and returns the partial
	// plaintext, so the honest preview assertion is "no tail + trunc marker".
	if strings.Contains(c.textView.Text(), "FINAL-TAIL") ||
		!strings.Contains(c.textView.Text(), "[truncated") {
		t.Fatalf("capped preview should stop at the cap: %q",
			shorten(c.textView.Text(), 160))
	}
	if err := c.loadSpooledBody(rec.ID); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(c.textView.Text(), "FINAL-TAIL") {
		t.Fatal("full gzip body was not decoded into the text inspector")
	}
	if strings.Contains(c.textView.Text(), "[truncated") {
		t.Fatal("full gzip body still shows the truncation marker")
	}
}

// The on-demand read is the only place the app allocates a whole body; an
// explicit ceiling keeps that bounded and reports a readable reason.
func TestSpoolReadCapIsReportedToGUI(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	path := filepath.Join(dir, "proxyware-body-huge.bin")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(int64(localcapture.MaxSpoolBodyRead) + 1); err != nil {
		f.Close()
		t.Fatal(err)
	}
	f.Close()
	rec := &localcapture.Record{
		Method: "GET", Host: "huge.example.com", Status: "200",
		RespRaw: []byte("preview"), RespTrunc: true,
		RespSize: localcapture.MaxSpoolBodyRead + 1, BodyPath: path,
	}
	store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)
	c.ex.menuRecord = rec.ID
	clickMenuItem(t, c, "载入完整响应体")
	msg := lastMessage(c)
	if !strings.Contains(msg, "超过查看上限") {
		t.Fatalf("cap was not surfaced as GUI feedback: %q", msg)
	}
	if len(c.spoolBodies) != 0 {
		t.Fatal("oversized body was cached")
	}
}

// Kernel-level guard symmetry: a file with the right name but the wrong
// directory is never readable or deletable, even when its name matches.
func TestSpoolGuardUsesDirectoryNotOnlyFilename(t *testing.T) {
	_, store, dir := spoolBoundaryController(t)
	nested := filepath.Join(dir, "nested")
	if err := os.MkdirAll(nested, 0700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(nested, "proxyware-body-nested.bin")
	if err := os.WriteFile(path, []byte("nested"), 0600); err != nil {
		t.Fatal(err)
	}
	r := &localcapture.Record{BodyPath: path}
	if store.HasSpooledBody(r) {
		t.Fatal(fmt.Sprintf("nested directory %s passed the guard", nested))
	}
	if _, err := store.SpooledBody(r); err == nil {
		t.Fatal("nested spool file was readable")
	}
}

// The entry must be reachable through the real event dispatcher, not only by
// calling its callback. A taller menu can paint fine yet be unclickable if the
// popup is clamped against the status bar.
func TestSpoolMenuItemIsHittableInTheRealFrame(t *testing.T) {
	c, tree, root, cfg := menuLayoutEnv(t)
	dir := t.TempDir()
	if err := c.proxy.SetSpoolDir(dir); err != nil {
		t.Fatal(err)
	}
	full := bytes.Repeat([]byte{0x7B}, localcapture.MaxBodyBytes+256)
	rec := spoolRecord(t, dir, full)
	c.store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)
	c.ex.menuRecord = rec.ID
	c.buildContextMenu()
	rect := c.ex.ctxMenu.MenuRect()
	x, y := c.clampMenuPosition(300, 240)
	c.ex.ctxMenu.Show(x, y)
	if y+rect.Height > 800-statusH-8 {
		t.Fatalf("menu bottom %v exceeds the status-bar inset", y+rect.Height)
	}
	idx := -1
	for i, it := range c.ex.ctxMenu.Items() {
		if it.Label == "载入完整响应体" {
			idx = i
			if it.Disabled {
				t.Fatal("spool item disabled for a valid spool file")
			}
		}
		if i > 0 && idx < 0 && it.Divider {
			t.Fatal("a divider precedes the spool item; hit offset must be recomputed")
		}
	}
	if idx < 0 {
		t.Fatal("spool item missing")
	}
	ix, iy := x+20, y+cfg.SpaceXS+float32(idx)*c.ex.ctxMenu.ItemHeight()+c.ex.ctxMenu.ItemHeight()/2
	if hit := tree.HitTest(ix, iy); hit != c.ex.ctxMenu.ElementID() {
		t.Fatalf("spool item not hittable: hit=%v want=%v", hit, c.ex.ctxMenu.ElementID())
	}
	h := core.HostInput{Tree: tree}
	h.Handle(&event.Event{Type: event.MouseDown, Button: event.MouseButtonLeft, GlobalX: ix, GlobalY: iy})
	h.Handle(&event.Event{Type: event.MouseUp, Button: event.MouseButtonLeft, GlobalX: ix, GlobalY: iy})
	if c.ex.ctxMenu.IsVisible() {
		t.Fatal("menu item click did not activate and close the menu")
	}
	if got := c.hexView.Data(); !bytes.Equal(got, full) {
		t.Fatalf("real menu click loaded %d bytes, want %d", len(got), len(full))
	}
	_ = root
}

// Hex edits are cached per (record, side). Deleting a session must drop its
// edited bytes just like the spool cache; otherwise a long debugging session
// with MaxSessions set leaks one full Hex buffer per evicted record.
func TestHexEditsArePrunedWithKernelRecordSet(t *testing.T) {
	c, store, _ := spoolBoundaryController(t)
	a := &localcapture.Record{Method: "GET", Host: "a.example.com", Status: "200"}
	b := &localcapture.Record{Method: "GET", Host: "b.example.com", Status: "200"}
	store.Add(a)
	store.Add(b)
	c.refresh()
	c.selectRecordIndex(0)
	c.setView("hex")
	c.rememberEdit([]byte{0xAA, 0xBB, 0xCC})
	if len(c.edited) != 1 {
		t.Fatalf("edit was not cached: %+v", c.edited)
	}
	store.Delete(a.ID)
	c.refresh()
	if len(c.edited) != 0 {
		t.Fatalf("deleted session still holds %d edited buffers", len(c.edited))
	}
	// A live session's edit must survive the same refresh.
	c.selectRecordIndex(0)
	c.rememberEdit([]byte{0x01})
	store.Add(&localcapture.Record{Method: "GET", Host: "c.example.com", Status: "200"})
	c.refresh()
	if len(c.edited) != 1 {
		t.Fatalf("live edit was dropped: %+v", c.edited)
	}
	store.Clear()
	c.refresh()
	if len(c.edited) != 0 {
		t.Fatal("Clear left edited buffers behind")
	}
}

// The metrics header must describe the full body too, not the capped preview.
func TestSpoolFullBodyMetricsUsesFullEncodingLabel(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	var gz bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gz, gzip.NoCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(append(bytes.Repeat([]byte("data "), 4000), []byte("TAIL")...)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	full := gz.Bytes()
	if len(full) <= localcapture.MaxBodyBytes {
		t.Fatal("fixture too small")
	}
	rec := spoolRecord(t, dir, full)
	rec.RespHeaders = []localcapture.Header{{Key: "Content-Encoding", Value: "gzip"}}
	// A hand-edited / imported preview that cannot be decoded at all.
	rec.RespRaw = []byte("not-a-gzip-stream")
	rec.RespBody = ""
	store.Add(rec)
	c.refresh()
	c.selectRecordIndex(0)
	if !strings.Contains(c.metricsText.Text(), "编码 gzip 未") {
		t.Fatalf("preview metrics should flag the broken preview: %q", c.metricsText.Text())
	}
	if err := c.loadSpooledBody(rec.ID); err != nil {
		t.Fatal(err)
	}
	if got := c.metricsText.Text(); !strings.Contains(got, "已解码 gzip") ||
		strings.Contains(got, "编码 gzip 未") {
		t.Fatalf("full-body metrics kept the preview's encoding label: %q", got)
	}
}

// Loading full bodies one after another must not grow the GUI cache without
// bound; the oldest (smallest monotonic ID) is evicted first.
func TestSpoolBodyCacheIsBounded(t *testing.T) {
	c, store, dir := spoolBoundaryController(t)
	full := bytes.Repeat([]byte{0x44}, localcapture.MaxBodyBytes+128)
	var ids []int
	for i := 0; i < maxCachedSpoolBodies+3; i++ {
		r := spoolRecord(t, dir, full)
		// Each session needs its own spool file name so cleanup does not
		// remove a later record's file.
		name := filepath.Join(dir, fmt.Sprintf("proxyware-body-%d.bin", i))
		if err := os.WriteFile(name, full, 0600); err != nil {
			t.Fatal(err)
		}
		r.BodyPath = name
		store.Add(r)
		ids = append(ids, r.ID)
	}
	c.refresh()
	for _, id := range ids {
		if err := c.loadSpooledBody(id); err != nil {
			t.Fatal(err)
		}
	}
	if len(c.spoolBodies) != maxCachedSpoolBodies {
		t.Fatalf("cache holds %d bodies, want the cap %d", len(c.spoolBodies), maxCachedSpoolBodies)
	}
	want := ids[len(ids)-maxCachedSpoolBodies:]
	for _, id := range want {
		if _, ok := c.spoolBodies[id]; !ok {
			t.Fatalf("newest session #%d was evicted", id)
		}
	}
	for _, id := range ids[:len(ids)-maxCachedSpoolBodies] {
		if _, ok := c.spoolBodies[id]; ok {
			t.Fatalf("oldest session #%d should have been evicted", id)
		}
	}
}
