package panel

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"proxyware/capture"
)

// The GUI's 导出选中会话 action now writes a re-importable sidecar next to
// the cURL script. Both files must agree on the exact selected set.
func TestExportSelectedWritesReimportableJSONSidecar(t *testing.T) {
	c := newKernelController(t)
	dir := t.TempDir()
	curl := filepath.Join(dir, "custom-export.sh")
	c.SetCurlFile(curl)
	for _, path := range []string{"/one", "/two", "/three"} {
		c.store.Add(&capture.Record{Method: "GET", Host: "api.example.com",
			Path: path, Status: "200", RespBody: "ok", RespRaw: []byte("ok")})
	}
	c.refresh()
	c.table.SetSelectionEnabled(true)
	c.table.SetSelectedRows([]int{0, 2})
	c.exportSelected()
	msg := waitMessage(t, c)
	if !strings.Contains(msg, "已导出") || !strings.Contains(msg, "custom-export-sessions.json") {
		t.Fatalf("export feedback = %q", msg)
	}
	wantPath := selectedJSONPath(curl)
	if wantPath != filepath.Join(dir, "custom-export-sessions.json") {
		t.Fatalf("sidecar path = %q", wantPath)
	}
	data, err := os.ReadFile(wantPath)
	if err != nil {
		t.Fatalf("sidecar missing: %v", err)
	}
	text := string(data)
	for _, path := range []string{"/one", "/three"} {
		if !strings.Contains(text, path) {
			t.Errorf("sidecar lost %s: %s", path, text)
		}
	}
	if strings.Contains(text, "/two") {
		t.Errorf("unselected session leaked into sidecar: %s", text)
	}
	if _, err := os.Stat(curl); err != nil {
		t.Errorf("cURL export disappeared: %v", err)
	}
	// The sidecar is the same format ImportJSON consumes.
	fresh := capture.NewStore()
	if n, err := fresh.ImportJSON(wantPath); err != nil || n != 2 {
		t.Fatalf("sidecar is not re-importable: n=%d err=%v", n, err)
	}
}
