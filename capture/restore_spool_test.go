package capture

import (
	"os"
	"path/filepath"
	"testing"
)

func TestReplaceImportCleansReplacedSpoolFiles(t *testing.T) {
	for _, tc := range []struct {
		name    string
		restore func(*Store, string) (int, error)
	}{
		{"Restore", func(s *Store, p string) (int, error) { return s.Restore(p) }},
		{"RestoreHAR", func(s *Store, p string) (int, error) { return s.RestoreHAR(p) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := NewStore()
			dir := t.TempDir()
			s.SetSpoolDir(dir)
			old := filepath.Join(dir, "proxyware-body-old.bin")
			if err := os.WriteFile(old, []byte("old"), 0600); err != nil {
				t.Fatal(err)
			}
			s.Add(&Record{Method: "GET", Status: "200", BodyPath: old})
			var path string
			if tc.name == "Restore" {
				path = filepath.Join(t.TempDir(), "sessions.json")
				if err := os.WriteFile(path, []byte(`[{"method":"GET","host":"new","status":"200"}]`), 0600); err != nil {
					t.Fatal(err)
				}
			} else {
				path = filepath.Join(t.TempDir(), "sessions.har")
				if err := os.WriteFile(path, []byte(`{"log":{"version":"1.2","creator":{"name":"x","version":"1"},"entries":[]}}`), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := tc.restore(s, path); err != nil {
				t.Fatal(err)
			}
			if _, err := os.Stat(old); err == nil {
				t.Fatalf("%s left the replaced session's spool file behind: %s", tc.name, old)
			}
		})
	}
}
